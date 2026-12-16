"""Private, checkout-bound persistence for orchestration handoff records.

The records describe local persistence only. They confer no authority to run a
plan, dispatch an agent, or approve an action.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import sqlite3
import stat
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any

from cops.evidence.filesystem import SecureDirectoryError, open_directory_no_symlinks

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_RUN_ID = re.compile(r"[0-9a-f]{32}\Z")
_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,63}\Z")
_DB_NAME = "run.sqlite3"
_EVALUATION_LOCK_NAME = "evaluation.lock"
_RESERVATIONS_NAME = "reservations.sqlite3"
_CAPACITY_NAME = "reservation-capacity.sqlite3"
_MAX_TRANSITIONS = 1024
_MAX_EVIDENCE_BYTES = 65536
_MAX_PAYLOAD_BYTES = 8 * 1024 * 1024
_MAX_PAYLOADS = 16
_MAX_RESERVATIONS = 64
_MAX_TOMBSTONES = 1024
_MAX_SQLITE_IMAGE_BYTES = 64 * 1024 * 1024
_MAX_TOTAL_SQLITE_IMAGE_BYTES = 256 * 1024 * 1024
_MAX_SEMANTIC_BYTES = 8 * 1024 * 1024
_MAX_INVENTORY_SCHEMA_OBJECTS = 32
_MAX_INVENTORY_VM_STEPS = 1_000_000
_MAX_JSON_DEPTH = 16
_MAX_JSON_ITEMS = 4096
_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
_DIR_FLAGS = _OPEN_FLAGS | getattr(os, "O_DIRECTORY", 0)


class RunStoreError(Exception):
    """The private store cannot safely serve the requested operation."""

    code = "storage_unavailable"


class RunIntegrityError(RunStoreError):
    """The saved run is malformed or incompatible with this implementation."""

    code = "integrity_error"


class RunConflict(RunStoreError):
    """The expected version or handoff identity is no longer available."""

    code = "conflict"


class RunIdempotencyExpired(RunConflict):
    """The request key names a deliberately retired run and cannot be reused."""

    code = "idempotency_expired"


class RunStoreBusy(RunConflict):
    """A concurrent SQLite transaction temporarily prevents a store operation."""


class RunCapacityExceeded(RunConflict):
    """The shared idempotent run reservation bound is full."""


class RunCapacityPlanChanged(RunConflict):
    """A digest-bound shared-capacity operator plan is stale."""

    code = "pending_plan_changed"


class RunNotFound(RunStoreError):
    """No run exists under this checkout binding."""

    code = "not_found"


def _sqlite_failure(error: sqlite3.Error, message: str) -> RunStoreError:
    """Keep transient lock contention distinct from malformed saved state."""

    code = getattr(error, "sqlite_errorcode", None)
    if isinstance(code, int) and (code & 0xFF) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
        return RunStoreBusy("SQLite database is busy")
    return RunIntegrityError(message)


_PUBLIC_MESSAGES = {
    "storage_unavailable": "Private run storage is unavailable.",
    "integrity_error": "The saved run failed integrity checks.",
    "conflict": "The run changed or the handoff already exists.",
    "idempotency_expired": "The idempotency key belongs to a retired run.",
    "pending_plan_changed": "The pending reservation plan changed; review a new preview.",
    "not_found": "The run was not found.",
}


def _validate_reservation_replay(
    *,
    saved_plan: str,
    saved_policy: str,
    saved_snapshot: str,
    retention_state: str,
    plan: str,
    policy: str,
    snapshot: str,
) -> None:
    """Classify an existing idempotency key before replaying its run."""

    if retention_state != "active":
        raise RunIdempotencyExpired("request_id belongs to a retiring run")
    # The request key binds the caller's operation policy. Operation adapters
    # can legitimately have different runtime snapshots, so report a changed
    # binding before comparing the operation-specific snapshot.
    if saved_plan != plan or saved_policy != policy:
        raise RunConflict("request_id already binds another policy")
    if saved_snapshot != snapshot:
        raise RunIntegrityError("reservation runtime snapshot changed")


def run_response(run: dict[str, Any]) -> dict[str, Any]:
    """Wrap a run snapshot in the versioned application response."""

    return {"schema_version": "cops.mcp-response/v1", "ok": True, "run": run}


def error_response(error: RunStoreError) -> dict[str, Any]:
    """Return a bounded public error without exception or filesystem details."""

    if not isinstance(error, RunStoreError):
        raise TypeError("error must be a RunStoreError")
    return {
        "schema_version": "cops.mcp-response/v1",
        "ok": False,
        "error": {"code": error.code, "message": _PUBLIC_MESSAGES[error.code]},
    }


def _digest(value: str, label: str) -> str:
    if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
        raise ValueError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _run_id(value: str) -> str:
    if not isinstance(value, str) or _RUN_ID.fullmatch(value) is None:
        raise ValueError("run_id must be 32 lowercase hex characters")
    return value


def _label(value: str, name: str) -> str:
    if not isinstance(value, str) or _LABEL.fullmatch(value) is None:
        raise ValueError(f"{name} must be a bounded opaque identifier")
    return value


def _request_id(value: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 128
        or not value.isascii()
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise ValueError("request_id must be 1-128 printable ASCII characters")
    return value


def _validate_capacity_request(row: tuple[Any, ...]) -> None:
    request, run_id, plan, policy, snapshot, created, retention_state, retention_digest = row
    try:
        _request_id(request)
        _run_id(run_id)
        _digest(plan, "plan_sha256")
        _digest(policy, "policy_sha256")
        _digest(snapshot, "snapshot_sha256")
    except ValueError as error:
        raise RunIntegrityError("invalid saved reservation binding") from error
    if type(created) is not int or created < 0:
        raise RunIntegrityError("invalid reservation creation time")
    if retention_state == "active" and retention_digest is not None:
        raise RunIntegrityError("invalid active reservation retention binding")
    if retention_state == "deleting":
        try:
            _digest(retention_digest, "retention_digest")
        except ValueError as error:
            raise RunIntegrityError("invalid reservation retention digest") from error
    elif retention_state != "active":
        raise RunIntegrityError("invalid reservation retention state")


def _validate_capacity_tombstone(row: tuple[Any, ...]) -> None:
    request, run_id, retired, retirement = row
    try:
        _request_id(request)
        _run_id(run_id)
        _digest(retirement, "retirement_digest")
    except ValueError as error:
        raise RunIntegrityError("invalid saved retirement tombstone") from error
    if type(retired) is not int or retired < 0:
        raise RunIntegrityError("invalid reservation retirement time")


def _absolute_path(value: Path | str, name: str) -> Path:
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(f"{name} must be an absolute path without parent traversal")
    return path


def _private_dir(fd: int) -> None:
    metadata = os.fstat(fd)
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise RunStoreError("unsafe private directory")


def _private_file_permissions(metadata: os.stat_result) -> bool:
    """Check file type, owner and mode separately from the live link count."""
    return (
        stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid() and stat.S_IMODE(metadata.st_mode) == 0o600
    )


def _file_metadata(metadata: os.stat_result) -> None:
    if not _private_file_permissions(metadata) or metadata.st_nlink != 1:
        raise RunStoreError("unsafe private file")


def _identity(metadata: os.stat_result) -> tuple[int, int]:
    return (metadata.st_dev, metadata.st_ino)


def _pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _bad_constant(_value: str) -> None:
    raise ValueError("non-finite JSON number")


def _finite_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("non-finite JSON number")
    return parsed


def _evidence(value: bytes) -> tuple[str, str]:
    if not isinstance(value, bytes) or len(value) > _MAX_EVIDENCE_BYTES:
        raise ValueError("evidence must be bounded UTF-8 JSON bytes")
    try:
        source = value.decode("utf-8", errors="strict")
        parsed = json.loads(source, object_pairs_hook=_pairs_no_duplicates, parse_constant=_bad_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("evidence must be valid UTF-8 JSON") from error
    if not isinstance(parsed, dict):
        raise ValueError("evidence JSON must contain an object")

    items = 0

    def bounded(node: Any, depth: int) -> None:
        nonlocal items
        if depth > _MAX_JSON_DEPTH:
            raise ValueError("evidence JSON is too deeply nested")
        if isinstance(node, (dict, list)):
            items += len(node)
            if items > _MAX_JSON_ITEMS:
                raise ValueError("evidence JSON has too many items")
            for child in node.values() if isinstance(node, dict) else node:
                bounded(child, depth + 1)
        elif isinstance(node, float) and not math.isfinite(node):
            raise ValueError("evidence JSON contains a non-finite number")

    bounded(parsed, 1)
    return hashlib.sha256(value).hexdigest(), source


def _handoff(value: dict[str, str]) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"handoff_id", "from_actor", "to_actor"}:
        raise ValueError("handoff must have exactly three identifiers")
    return {name: _label(value[name], name) for name in ("handoff_id", "from_actor", "to_actor")}


def _payloads(value: dict[str, bytes] | None) -> dict[str, tuple[str, bytes]]:
    """Validate immutable large documents separately from transition evidence."""

    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > _MAX_PAYLOADS:
        raise ValueError("payloads must be a bounded mapping")
    result: dict[str, tuple[str, bytes]] = {}
    for label, raw in value.items():
        clean_label = _label(label, "payload label")
        if not isinstance(raw, bytes) or not 1 <= len(raw) <= _MAX_PAYLOAD_BYTES:
            raise ValueError("payload must be bounded bytes")
        try:
            json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_pairs_no_duplicates,
                parse_constant=_bad_constant,
                parse_float=_finite_float,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
            raise ValueError("payload must be valid UTF-8 JSON") from error
        result[clean_label] = (hashlib.sha256(raw).hexdigest(), raw)
    return result


class RunStore:
    """Record immutable plan bindings and atomic, versioned local handoffs."""

    def __init__(
        self,
        state_root: Path | str,
        checkout_dir: Path | str,
        snapshot_sha256: str,
        *,
        recover_reads: bool = True,
        capacity_root: Path | str | None = None,
        capacity_scope: Path | str | None = None,
    ) -> None:
        if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
            raise RunStoreError("safe POSIX directory access is unavailable")
        if type(recover_reads) is not bool:
            raise ValueError("recover_reads must be a boolean")
        self.state_root = _absolute_path(state_root, "state_root")
        self.checkout_dir = _absolute_path(checkout_dir, "checkout_dir")
        self.snapshot_sha256 = _digest(snapshot_sha256, "snapshot_sha256")
        self._recover_reads = recover_reads
        self._capacity_root: Path | None = None
        self._capacity_root_identity: tuple[int, int] | None = None
        self._capacity_scope: Path | None = None
        self._capacity_scope_identity: tuple[int, int] | None = None
        self.checkout_key = hashlib.sha256(os.fsencode(self.checkout_dir)).hexdigest()
        try:
            checkout_fd = open_directory_no_symlinks(self.checkout_dir)
            try:
                self._checkout_identity = _identity(os.fstat(checkout_fd))
            finally:
                os.close(checkout_fd)
            self._create_root()
            root_fd = open_directory_no_symlinks(self.state_root)
            try:
                _private_dir(root_fd)
                self._root_identity = _identity(os.fstat(root_fd))
            finally:
                os.close(root_fd)
            if capacity_root is not None:
                if capacity_scope is None:
                    raise RunStoreError("shared capacity scope is required")
                self._set_capacity_root(_absolute_path(capacity_root, "capacity_root"))
                self._set_capacity_scope(_absolute_path(capacity_scope, "capacity_scope"))
            elif capacity_scope is not None:
                raise RunStoreError("shared capacity root is required")
        except (OSError, SecureDirectoryError) as error:
            raise RunStoreError("private run storage is unavailable") from error

    def _set_capacity_root(self, root: Path) -> None:
        fd = open_directory_no_symlinks(root)
        try:
            _private_dir(fd)
            identity = _identity(os.fstat(fd))
        finally:
            os.close(fd)
        if self._capacity_root is not None and (
            self._capacity_root != root or self._capacity_root_identity != identity
        ):
            raise RunIntegrityError("shared capacity root changed")
        self._capacity_root = root
        self._capacity_root_identity = identity

    def _set_capacity_scope(self, root: Path) -> None:
        fd = open_directory_no_symlinks(root)
        try:
            identity = _identity(os.fstat(fd))
        finally:
            os.close(fd)
        if self._capacity_scope is not None and (
            self._capacity_scope != root or self._capacity_scope_identity != identity
        ):
            raise RunIntegrityError("shared capacity scope changed")
        self._capacity_scope = root
        self._capacity_scope_identity = identity

    @property
    def _capacity_scope_key(self) -> str:
        if self._capacity_scope is None or self._capacity_scope_identity is None:
            raise RunStoreError("shared capacity scope is unavailable")
        # Capacity follows the authenticated checkout object, not a lexical
        # alias to it.  Hard-linking directories is unavailable on supported
        # POSIX systems, while bind mounts retain the authenticated identity.
        return hashlib.sha256(
            f"{self._capacity_scope_identity[0]}:{self._capacity_scope_identity[1]}".encode("ascii")
        ).hexdigest()

    @property
    def _capacity_store_key(self) -> str:
        return hashlib.sha256(os.fsencode(self.state_root) + b"\0" + self.checkout_key.encode("ascii")).hexdigest()

    def _create_root(self) -> None:
        parent_fd = open_directory_no_symlinks(self.state_root.parent)
        try:
            try:
                os.mkdir(self.state_root.name, mode=0o700, dir_fd=parent_fd)
            except FileExistsError:
                pass
        finally:
            os.close(parent_fd)

    def _check_checkout(self) -> None:
        try:
            fd = open_directory_no_symlinks(self.checkout_dir)
            try:
                if _identity(os.fstat(fd)) != self._checkout_identity:
                    raise RunIntegrityError("checkout directory changed")
            finally:
                os.close(fd)
        except OSError as error:
            raise RunIntegrityError("checkout directory changed") from error

    @contextmanager
    def _directory(self, run_id: str) -> Iterator[int]:
        _run_id(run_id)
        self._check_checkout()
        root_fd = namespace_fd = run_fd = -1
        try:
            root_fd = open_directory_no_symlinks(self.state_root)
            _private_dir(root_fd)
            if _identity(os.fstat(root_fd)) != self._root_identity:
                raise RunIntegrityError("private state root changed")
            namespace_fd = os.open(self.checkout_key, _DIR_FLAGS, dir_fd=root_fd)
            _private_dir(namespace_fd)
            try:
                run_fd = os.open(run_id, _DIR_FLAGS, dir_fd=namespace_fd)
            except FileNotFoundError as error:
                raise RunNotFound("run not found") from error
            _private_dir(run_fd)
            self._check_run_path(run_id, run_fd)
            # The root and namespace descriptors are needed only for the
            # no-symlink traversal above.  Keeping them open for every locked
            # run multiplies descriptor use across a bounded retirement batch;
            # the verified run descriptor and end-of-context path check retain
            # the identity guarantee after traversal is complete.
            os.close(namespace_fd)
            namespace_fd = -1
            os.close(root_fd)
            root_fd = -1
            yield run_fd
            self._check_checkout()
            self._check_run_path(run_id, run_fd)
        except (OSError, SecureDirectoryError) as error:
            raise RunStoreError("private run storage is unavailable") from error
        finally:
            for fd in (run_fd, namespace_fd, root_fd):
                if fd >= 0:
                    os.close(fd)

    def _check_run_path(self, run_id: str, expected_fd: int) -> None:
        try:
            reopened = open_directory_no_symlinks(self.state_root / self.checkout_key / run_id)
            try:
                _private_dir(reopened)
                if _identity(os.fstat(reopened)) != _identity(os.fstat(expected_fd)):
                    raise RunIntegrityError("run directory changed")
            finally:
                os.close(reopened)
        except OSError as error:
            raise RunIntegrityError("run directory changed") from error

    def _create_run_files(self, run_id: str, *, recover: bool = False) -> None:
        root_fd = namespace_fd = run_fd = db_fd = -1
        try:
            root_fd = open_directory_no_symlinks(self.state_root)
            _private_dir(root_fd)
            if _identity(os.fstat(root_fd)) != self._root_identity:
                raise RunIntegrityError("private state root changed")
            try:
                os.mkdir(self.checkout_key, mode=0o700, dir_fd=root_fd)
            except FileExistsError:
                pass
            namespace_fd = os.open(self.checkout_key, _DIR_FLAGS, dir_fd=root_fd)
            _private_dir(namespace_fd)
            try:
                os.mkdir(run_id, mode=0o700, dir_fd=namespace_fd)
            except FileExistsError:
                if not recover:
                    raise
            run_fd = os.open(run_id, _DIR_FLAGS, dir_fd=namespace_fd)
            _private_dir(run_fd)
            try:
                db_fd = os.open(
                    _DB_NAME,
                    os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                    dir_fd=run_fd,
                )
            except FileExistsError:
                if not recover:
                    raise
                db_fd = os.open(_DB_NAME, _OPEN_FLAGS, dir_fd=run_fd)
            _file_metadata(os.fstat(db_fd))
            self._check_run_path(run_id, run_fd)
        except OSError as error:
            raise RunStoreError("private run storage is unavailable") from error
        finally:
            for fd in (db_fd, run_fd, namespace_fd, root_fd):
                if fd >= 0:
                    os.close(fd)

    @staticmethod
    def _check_sidecars(run_fd: int, name: str = _DB_NAME, *, allow_journal: bool = True) -> None:
        for suffix in ("-journal", "-wal", "-shm"):
            try:
                metadata = os.stat(name + suffix, dir_fd=run_fd, follow_symlinks=False)
                # SQLite can unlink its rollback journal during stat. Recheck the
                # name once and apply the usual checks to any replacement.
                if (
                    suffix == "-journal"
                    and allow_journal
                    and metadata.st_nlink == 0
                    and _private_file_permissions(metadata)
                ):
                    metadata = os.stat(name + suffix, dir_fd=run_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if suffix == "-journal" and not allow_journal:
                raise RunStoreBusy("SQLite database has pending recovery")
            if suffix != "-journal":
                raise RunStoreError("unexpected SQLite sidecar")
            _file_metadata(metadata)

    @contextmanager
    def _connection(self, run_id: str, *, write: bool) -> Iterator[sqlite3.Connection]:
        """Open one verified database; callers manage their own transactions."""

        db_fd = -1
        with self._directory(run_id) as run_fd:
            try:
                self._check_sidecars(run_fd, allow_journal=write or self._recover_reads)
                db_fd = os.open(_DB_NAME, _OPEN_FLAGS, dir_fd=run_fd)
                original = os.fstat(db_fd)
                _file_metadata(original)
                db_path = self.state_root / self.checkout_key / run_id / _DB_NAME
                recovering = write or self._recover_reads
                mode = "rw" if recovering else "ro"
                uri = db_path.as_uri() + f"?mode={mode}&nofollow=1"
                db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5.0)
                try:
                    self._check_run_path(run_id, run_fd)
                    if _identity(os.stat(_DB_NAME, dir_fd=run_fd, follow_symlinks=False)) != _identity(original):
                        raise RunIntegrityError("database file changed")
                    db.execute("PRAGMA trusted_schema = OFF")
                    db.execute("PRAGMA foreign_keys = ON")
                    db.execute("PRAGMA busy_timeout = 5000")
                    if not recovering:
                        db.execute("PRAGMA query_only = ON")
                    else:
                        db.execute("PRAGMA synchronous = FULL")
                    if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                        raise RunIntegrityError("unsupported SQLite journal mode")
                    if (
                        db.execute("PRAGMA trusted_schema").fetchone()[0] != 0
                        or db.execute("PRAGMA foreign_keys").fetchone()[0] != 1
                    ):
                        raise RunStoreError("SQLite integrity controls unavailable")
                    if db.execute("PRAGMA synchronous").fetchone()[0] != 2:
                        raise RunStoreError("SQLite synchronous mode unavailable")
                    if not write:
                        db.execute("PRAGMA query_only = ON")
                    yield db
                finally:
                    db.close()
                    self._check_sidecars(run_fd, allow_journal=write or self._recover_reads)
                    self._check_run_path(run_id, run_fd)
                    current = os.stat(_DB_NAME, dir_fd=run_fd, follow_symlinks=False)
                    _file_metadata(current)
                    if _identity(current) != _identity(original):
                        raise RunIntegrityError("database file changed")
            except OSError as error:
                raise RunStoreError("private run storage is unavailable") from error
            finally:
                if db_fd >= 0:
                    os.close(db_fd)

    @staticmethod
    def _initialize(
        db: sqlite3.Connection,
        run_id: str,
        checkout_key: str,
        checkout_identity: tuple[int, int],
        snapshot: str,
        plan: str,
        initial: tuple[dict[str, str], str, bytes] | None = None,
        initial_payloads: dict[str, tuple[str, bytes]] | None = None,
    ) -> None:
        db.execute("BEGIN IMMEDIATE")
        try:
            for statement in (
                """CREATE TABLE binding (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    run_id TEXT NOT NULL, checkout_key TEXT NOT NULL,
                    checkout_dev TEXT NOT NULL, checkout_ino TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL, plan_sha256 TEXT NOT NULL,
                    version INTEGER NOT NULL CHECK (version BETWEEN 0 AND 1024)
                )""",
                """CREATE TABLE handoffs (
                    handoff_id TEXT PRIMARY KEY, from_actor TEXT NOT NULL,
                    to_actor TEXT NOT NULL, sequence INTEGER NOT NULL UNIQUE
                )""",
                """CREATE TABLE evidence (
                    sha256 TEXT PRIMARY KEY, json_bytes BLOB NOT NULL
                )""",
                """CREATE TABLE history (
                    version INTEGER PRIMARY KEY,
                    handoff_id TEXT NOT NULL UNIQUE REFERENCES handoffs(handoff_id),
                    evidence_sha256 TEXT NOT NULL REFERENCES evidence(sha256),
                    status TEXT NOT NULL CHECK (status = 'recorded')
                )""",
            ):
                db.execute(statement)
            if initial_payloads:
                db.execute("""CREATE TABLE payloads (
                    label TEXT PRIMARY KEY, sha256 TEXT NOT NULL,
                    json_bytes BLOB NOT NULL, transition_version INTEGER NOT NULL
                    REFERENCES history(version)
                )""")
            db.execute(
                "INSERT INTO binding VALUES (1, ?, ?, ?, ?, ?, ?, 0)",
                (run_id, checkout_key, str(checkout_identity[0]), str(checkout_identity[1]), snapshot, plan),
            )
            if initial is not None:
                handoff, digest, evidence = initial
                db.execute("INSERT INTO evidence(sha256, json_bytes) VALUES (?, ?)", (digest, evidence))
                db.execute(
                    "INSERT INTO handoffs(handoff_id, from_actor, to_actor, sequence) VALUES (?, ?, ?, 1)",
                    (handoff["handoff_id"], handoff["from_actor"], handoff["to_actor"]),
                )
                db.execute(
                    "INSERT INTO history(version, handoff_id, evidence_sha256, status) VALUES (1, ?, ?, 'recorded')",
                    (handoff["handoff_id"], digest),
                )
                db.execute("UPDATE binding SET version = 1 WHERE singleton = 1")
            if initial_payloads:
                if initial is None:
                    raise ValueError("initial payloads require an initial transition")
                for label, (payload_digest, raw) in initial_payloads.items():
                    db.execute(
                        "INSERT INTO payloads(label, sha256, json_bytes, transition_version) VALUES (?, ?, ?, 1)",
                        (label, payload_digest, raw),
                    )
            db.execute(f"PRAGMA user_version = {2 if initial_payloads else 1}")
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def create_run(self, plan_sha256: str) -> dict[str, Any]:
        plan = _digest(plan_sha256, "plan_sha256")
        self._check_checkout()
        self._require_legacy_run_creation()
        run_id = secrets.token_hex(16)
        self._create_run_files(run_id)
        try:
            with self._connection(run_id, write=True) as db:
                self._initialize(db, run_id, self.checkout_key, self._checkout_identity, self.snapshot_sha256, plan)
            return self.read_run(run_id)
        except sqlite3.Error as error:
            raise RunIntegrityError("database initialization failed") from error

    def _require_legacy_run_creation(self) -> None:
        """Allow unreserved starts only in a genuinely unbound namespace."""

        if self._capacity_root is not None:
            raise RunConflict("shared capacity requires an idempotent run start")
        try:
            with self._reservation_connection(read_only=True, allow_journal=True, missing_is_not_found=True) as db:
                db.execute("BEGIN")
                version = db.execute("PRAGMA user_version").fetchone()[0]
                capacity_binding = db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name = 'capacity_binding' COLLATE NOCASE"
                ).fetchone()
                if version == 4 or capacity_binding is not None:
                    raise RunConflict("shared capacity requires an idempotent run start")
                if version not in (0, 1, 2, 3) or db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                    raise RunIntegrityError("reservation index is malformed")
        except RunNotFound:
            return
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "reservation index is malformed") from error

    @contextmanager
    def _reservation_connection(
        self,
        *,
        read_only: bool = False,
        allow_journal: bool = False,
        recover_journal: bool = False,
        missing_is_not_found: bool = False,
    ) -> Iterator[sqlite3.Connection]:
        """Open the private checkout reservation index with the run-store safeguards."""

        accepts_journal = allow_journal or recover_journal or not read_only
        self._check_checkout()
        root_fd = namespace_fd = file_fd = -1
        try:
            root_fd = open_directory_no_symlinks(self.state_root)
            _private_dir(root_fd)
            if _identity(os.fstat(root_fd)) != self._root_identity:
                raise RunIntegrityError("private state root changed")
            if not read_only:
                try:
                    os.mkdir(self.checkout_key, mode=0o700, dir_fd=root_fd)
                except FileExistsError:
                    pass
            try:
                namespace_fd = os.open(self.checkout_key, _DIR_FLAGS, dir_fd=root_fd)
            except FileNotFoundError as error:
                if read_only and missing_is_not_found:
                    raise RunNotFound("reservation index not found") from error
                raise
            _private_dir(namespace_fd)
            namespace_path = self.state_root / self.checkout_key

            def check_namespace() -> None:
                reopened = open_directory_no_symlinks(namespace_path)
                try:
                    _private_dir(reopened)
                    if _identity(os.fstat(reopened)) != _identity(os.fstat(namespace_fd)):
                        raise RunIntegrityError("checkout namespace changed")
                finally:
                    os.close(reopened)

            check_namespace()
            if read_only:
                try:
                    file_fd = os.open(_RESERVATIONS_NAME, _OPEN_FLAGS, dir_fd=namespace_fd)
                except FileNotFoundError as error:
                    if missing_is_not_found:
                        raise RunNotFound("reservation index not found") from error
                    raise
            else:
                try:
                    file_fd = os.open(
                        _RESERVATIONS_NAME,
                        os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                        0o600,
                        dir_fd=namespace_fd,
                    )
                except FileExistsError:
                    file_fd = os.open(_RESERVATIONS_NAME, _OPEN_FLAGS, dir_fd=namespace_fd)
            original = os.fstat(file_fd)
            _file_metadata(original)
            self._check_sidecars(namespace_fd, _RESERVATIONS_NAME, allow_journal=accepts_journal)
            # SQLite needs a writable handle to roll back interrupted transactions under query_only.
            mode = "ro" if read_only and not recover_journal else "rw"
            uri = (namespace_path / _RESERVATIONS_NAME).as_uri() + f"?mode={mode}&nofollow=1"
            db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5.0)
            try:
                check_namespace()
                current = os.stat(_RESERVATIONS_NAME, dir_fd=namespace_fd, follow_symlinks=False)
                _file_metadata(current)
                if _identity(current) != _identity(original):
                    raise RunIntegrityError("reservation index changed")
                db.execute("PRAGMA trusted_schema = OFF")
                db.execute("PRAGMA foreign_keys = ON")
                db.execute("PRAGMA busy_timeout = 5000")
                if read_only:
                    db.execute("PRAGMA query_only = ON")
                else:
                    db.execute("PRAGMA synchronous = FULL")
                if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                    raise RunIntegrityError("unsupported reservation journal mode")
                if (
                    db.execute("PRAGMA trusted_schema").fetchone()[0] != 0
                    or db.execute("PRAGMA foreign_keys").fetchone()[0] != 1
                    or (read_only and db.execute("PRAGMA query_only").fetchone()[0] != 1)
                    or (not read_only and db.execute("PRAGMA synchronous").fetchone()[0] != 2)
                ):
                    raise RunStoreError("SQLite reservation integrity controls unavailable")
                yield db
            finally:
                db.close()
                self._check_sidecars(namespace_fd, _RESERVATIONS_NAME, allow_journal=accepts_journal)
                check_namespace()
                self._check_checkout()
                current = os.stat(_RESERVATIONS_NAME, dir_fd=namespace_fd, follow_symlinks=False)
                _file_metadata(current)
                if _identity(current) != _identity(original):
                    raise RunIntegrityError("reservation index changed")
        except (OSError, SecureDirectoryError) as error:
            raise RunStoreError("private reservation storage is unavailable") from error
        finally:
            for fd in (file_fd, namespace_fd, root_fd):
                if fd >= 0:
                    os.close(fd)

    @contextmanager
    def _capacity_connection(self) -> Iterator[sqlite3.Connection]:
        """Open the installation-wide capacity index without following links."""

        if self._capacity_root is None or self._capacity_root_identity is None:
            raise RunStoreError("shared capacity storage is unavailable")
        root_fd = file_fd = -1
        try:
            root_fd = open_directory_no_symlinks(self._capacity_root)
            _private_dir(root_fd)
            if _identity(os.fstat(root_fd)) != self._capacity_root_identity:
                raise RunIntegrityError("shared capacity root changed")
            try:
                file_fd = os.open(
                    _CAPACITY_NAME,
                    os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                    dir_fd=root_fd,
                )
            except FileExistsError:
                file_fd = os.open(_CAPACITY_NAME, _OPEN_FLAGS, dir_fd=root_fd)
            original = os.fstat(file_fd)
            _file_metadata(original)
            self._check_sidecars(root_fd, _CAPACITY_NAME)
            uri = (self._capacity_root / _CAPACITY_NAME).as_uri() + "?mode=rw&nofollow=1"
            db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5.0)
            try:
                current = os.stat(_CAPACITY_NAME, dir_fd=root_fd, follow_symlinks=False)
                _file_metadata(current)
                if _identity(current) != _identity(original):
                    raise RunIntegrityError("shared capacity index changed")
                db.execute("PRAGMA trusted_schema = OFF")
                db.execute("PRAGMA foreign_keys = ON")
                db.execute("PRAGMA busy_timeout = 5000")
                db.execute("PRAGMA synchronous = FULL")
                if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                    raise RunIntegrityError("unsupported capacity journal mode")
                if (
                    db.execute("PRAGMA trusted_schema").fetchone()[0] != 0
                    or db.execute("PRAGMA foreign_keys").fetchone()[0] != 1
                    or db.execute("PRAGMA synchronous").fetchone()[0] != 2
                ):
                    raise RunStoreError("SQLite capacity integrity controls unavailable")
                yield db
            finally:
                db.close()
                self._check_sidecars(root_fd, _CAPACITY_NAME)
                current = os.stat(_CAPACITY_NAME, dir_fd=root_fd, follow_symlinks=False)
                _file_metadata(current)
                if _identity(current) != _identity(original):
                    raise RunIntegrityError("shared capacity index changed")
        except (OSError, SecureDirectoryError) as error:
            raise RunStoreError("shared capacity storage is unavailable") from error
        finally:
            for fd in (file_fd, root_fd):
                if fd >= 0:
                    os.close(fd)

    @contextmanager
    def _capacity_read_connection(self, *, immutable: bool = True) -> Iterator[sqlite3.Connection]:
        """Read an existing pool and permit SQLite rollback recovery for runtime callers."""

        if self._capacity_root is None or self._capacity_root_identity is None:
            raise RunStoreError("shared capacity storage is unavailable")
        root_fd = file_fd = -1
        try:
            root_fd = open_directory_no_symlinks(self._capacity_root)
            _private_dir(root_fd)
            if _identity(os.fstat(root_fd)) != self._capacity_root_identity:
                raise RunIntegrityError("shared capacity root changed")
            self._check_sidecars(root_fd, _CAPACITY_NAME, allow_journal=not immutable)
            file_fd = os.open(_CAPACITY_NAME, _OPEN_FLAGS, dir_fd=root_fd)
            original = os.fstat(file_fd)
            _file_metadata(original)
            uri = self._capacity_root.joinpath(_CAPACITY_NAME).as_uri()
            # query_only blocks SQL writes. SQLite still needs a writable
            # handle to roll back an interrupted transaction before runtime reads.
            if immutable:
                uri += "?mode=ro&nofollow=1&immutable=1"
            else:
                uri += "?mode=rw&nofollow=1"
            db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=0.0 if immutable else 5.0)
            try:
                current = os.stat(_CAPACITY_NAME, dir_fd=root_fd, follow_symlinks=False)
                _file_metadata(current)
                if _identity(current) != _identity(original):
                    raise RunIntegrityError("shared capacity index changed")
                db.execute("PRAGMA trusted_schema = OFF")
                db.execute("PRAGMA query_only = ON")
                if (
                    db.execute("PRAGMA trusted_schema").fetchone()[0] != 0
                    or db.execute("PRAGMA query_only").fetchone()[0] != 1
                ):
                    raise RunStoreError("SQLite capacity integrity controls unavailable")
                yield db
            finally:
                db.close()
                self._check_sidecars(root_fd, _CAPACITY_NAME, allow_journal=not immutable)
                current = os.stat(_CAPACITY_NAME, dir_fd=root_fd, follow_symlinks=False)
                _file_metadata(current)
                if _identity(current) != _identity(original):
                    raise RunIntegrityError("shared capacity index changed")
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "capacity index is malformed") from error
        except (OSError, SecureDirectoryError) as error:
            raise RunStoreError("shared capacity storage is unavailable") from error
        finally:
            for fd in (file_fd, root_fd):
                if fd >= 0:
                    os.close(fd)

    @staticmethod
    def _check_empty_capacity_schema(db: sqlite3.Connection) -> None:
        if db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone() is not None or db.execute(
            "PRAGMA quick_check(1)"
        ).fetchone() != ("ok",):
            raise RunIntegrityError("incomplete capacity schema")

    def _capacity_schema(self, db: sqlite3.Connection) -> None:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            self._check_empty_capacity_schema(db)
            db.execute("""CREATE TABLE binding (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                root_dev TEXT NOT NULL, root_ino TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE stores (
                store_key TEXT PRIMARY KEY, state_root_sha256 TEXT NOT NULL,
                state_root_path TEXT NOT NULL,
                state_dev TEXT NOT NULL, state_ino TEXT NOT NULL,
                checkout_key TEXT NOT NULL, checkout_dev TEXT NOT NULL, checkout_ino TEXT NOT NULL,
                capacity_scope_key TEXT NOT NULL, capacity_scope_dev TEXT NOT NULL,
                capacity_scope_ino TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE requests (
                store_key TEXT NOT NULL REFERENCES stores(store_key), request_id TEXT NOT NULL,
                run_id TEXT NOT NULL, plan_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL,
                snapshot_sha256 TEXT NOT NULL, created_at_ns INTEGER NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'retiring')),
                retirement_digest TEXT,
                CHECK ((state = 'retiring') = (retirement_digest IS NOT NULL)),
                PRIMARY KEY (store_key, request_id), UNIQUE (store_key, run_id)
            )""")
            db.execute("""CREATE TABLE tombstones (
                store_key TEXT NOT NULL REFERENCES stores(store_key), request_id TEXT NOT NULL,
                run_id TEXT NOT NULL, retired_at_ns INTEGER NOT NULL, retirement_digest TEXT NOT NULL,
                PRIMARY KEY (store_key, request_id), UNIQUE (store_key, run_id)
            )""")
            db.execute("""CREATE TABLE migration (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                state TEXT NOT NULL CHECK (state IN ('migrating', 'ready', 'failed')),
                inventory_digest TEXT, started_at_ns INTEGER, completed_at_ns INTEGER
            )""")
            db.execute("""CREATE TABLE imports (
                store_key TEXT PRIMARY KEY REFERENCES stores(store_key),
                inventory_digest TEXT NOT NULL, imported_at_ns INTEGER NOT NULL,
                request_count INTEGER NOT NULL, tombstone_count INTEGER NOT NULL
            )""")
            db.execute("""CREATE TABLE migration_entries (
                store_key TEXT PRIMARY KEY,
                inventory_digest TEXT NOT NULL,
                ordinal INTEGER NOT NULL UNIQUE,
                manifest_json TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('pending', 'imported'))
            )""")
            db.execute("""CREATE TABLE migration_progress (
                store_key TEXT PRIMARY KEY REFERENCES migration_entries(store_key),
                inventory_digest TEXT NOT NULL,
                ordinal INTEGER NOT NULL UNIQUE,
                original_dev TEXT NOT NULL, original_ino TEXT NOT NULL,
                original_sha256 TEXT NOT NULL,
                original_version INTEGER NOT NULL CHECK (original_version BETWEEN 1 AND 4),
                legacy_created_at_ns INTEGER NOT NULL,
                expected_v4_semantic_sha256 TEXT NOT NULL,
                upgraded_dev TEXT, upgraded_ino TEXT, upgraded_sha256 TEXT,
                CHECK ((upgraded_dev IS NULL AND upgraded_ino IS NULL AND upgraded_sha256 IS NULL)
                    OR (upgraded_dev IS NOT NULL AND upgraded_ino IS NOT NULL
                        AND upgraded_sha256 IS NOT NULL))
            )""")
            db.execute("""CREATE TABLE pending_reconciliations (
                capacity_scope_key TEXT NOT NULL,
                before_ns INTEGER NOT NULL,
                plan_digest TEXT NOT NULL,
                reconciled_at_ns INTEGER NOT NULL,
                promoted_count INTEGER NOT NULL,
                reclaimed_count INTEGER NOT NULL,
                PRIMARY KEY (capacity_scope_key, before_ns, plan_digest)
            )""")
            db.execute(
                "INSERT INTO binding VALUES (1, ?, ?)",
                (str(self._capacity_root_identity[0]), str(self._capacity_root_identity[1])),
            )
            db.execute("INSERT INTO migration VALUES (1, 'migrating', NULL, NULL, NULL)")
            db.execute("PRAGMA user_version = 5")
            version = 5
        if version == 3 and db.execute("PRAGMA query_only").fetchone() == (0,):
            # The v3 pool is already operator attested. Upgrade only under the
            # caller's write transaction; immutable status reads stay read only.
            db.execute("""CREATE TABLE requests_v4 (
                store_key TEXT NOT NULL REFERENCES stores(store_key), request_id TEXT NOT NULL,
                run_id TEXT NOT NULL, plan_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL,
                snapshot_sha256 TEXT NOT NULL, created_at_ns INTEGER NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'retiring')),
                retirement_digest TEXT,
                CHECK ((state = 'retiring') = (retirement_digest IS NOT NULL)),
                PRIMARY KEY (store_key, request_id), UNIQUE (store_key, run_id)
            )""")
            db.execute("""INSERT INTO requests_v4
                (store_key, request_id, run_id, plan_sha256, policy_sha256,
                 snapshot_sha256, created_at_ns, state, retirement_digest)
                SELECT store_key, request_id, run_id, plan_sha256, policy_sha256,
                       snapshot_sha256, created_at_ns, state, NULL FROM requests""")
            db.execute("DROP TABLE requests")
            db.execute("ALTER TABLE requests_v4 RENAME TO requests")
            db.execute("PRAGMA user_version = 4")
            version = 4
        if version == 4 and db.execute("PRAGMA query_only").fetchone() == (0,):
            # An interrupted v4 import has no authenticated per-store progress.
            # Upgrading its schema would make a retry appear safe after local
            # indexes may already have changed.  Only an already-ready pool or
            # an untouched, empty v4 pool can advance to v5.
            migration_row = db.execute("SELECT state, inventory_digest FROM migration WHERE singleton = 1").fetchone()
            if (
                migration_row is None
                or migration_row[0] not in {"migrating", "ready", "failed"}
                or (
                    migration_row[0] == "migrating"
                    and (
                        migration_row[1] is not None
                        or db.execute("SELECT 1 FROM migration_entries LIMIT 1").fetchone()
                        or db.execute("SELECT 1 FROM imports LIMIT 1").fetchone()
                    )
                )
            ):
                raise RunIntegrityError("unverifiable v4 capacity migration progress")
            # A pre-v5 ready pool has no progress to backfill. Its saved
            # manifest remains the retry authority after routine writes.
            if migration_row[0] == "migrating":
                db.execute("""CREATE TABLE migration_progress (
                    store_key TEXT PRIMARY KEY REFERENCES migration_entries(store_key),
                    inventory_digest TEXT NOT NULL,
                    ordinal INTEGER NOT NULL UNIQUE,
                    original_dev TEXT NOT NULL, original_ino TEXT NOT NULL,
                    original_sha256 TEXT NOT NULL,
                    original_version INTEGER NOT NULL CHECK (original_version BETWEEN 1 AND 4),
                    legacy_created_at_ns INTEGER NOT NULL,
                    expected_v4_semantic_sha256 TEXT NOT NULL,
                    upgraded_dev TEXT, upgraded_ino TEXT, upgraded_sha256 TEXT,
                    CHECK ((upgraded_dev IS NULL AND upgraded_ino IS NULL AND upgraded_sha256 IS NULL)
                        OR (upgraded_dev IS NOT NULL AND upgraded_ino IS NOT NULL
                            AND upgraded_sha256 IS NOT NULL))
                )""")
                db.execute("PRAGMA user_version = 5")
                version = 5
        if version not in (3, 4, 5):
            raise RunIntegrityError("incompatible capacity schema")
        if db.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
            raise RunIntegrityError("capacity integrity check failed")
        rows = db.execute("SELECT root_dev, root_ino FROM binding LIMIT 2").fetchall()
        if rows != [(str(self._capacity_root_identity[0]), str(self._capacity_root_identity[1]))]:
            raise RunIntegrityError("shared capacity binding changed")
        migration = db.execute("SELECT state, inventory_digest FROM migration LIMIT 2").fetchall()
        if (
            len(migration) != 1
            or migration[0][0] not in {"migrating", "ready", "failed"}
            or (migration[0][1] is not None and _DIGEST.fullmatch(migration[0][1]) is None)
        ):
            raise RunIntegrityError("invalid shared capacity migration state")

    def _known_capacity_roots(self) -> tuple[Path, ...]:
        if self._capacity_root is None:
            return ()
        candidates = (
            self._capacity_root,
            self._capacity_root / "offline",
            self._capacity_root.parent / "cops-triad",
            self.state_root,
        )
        return tuple(dict.fromkeys(candidates))

    @staticmethod
    def _reservation_files(roots: tuple[Path, ...]) -> tuple[Path, ...]:
        """Securely census existing reservation indexes without opening SQLite."""

        found: list[Path] = []
        visited = 0
        for root in roots:
            try:
                root_fd = open_directory_no_symlinks(root)
            except FileNotFoundError:
                continue
            except (OSError, SecureDirectoryError) as error:
                # The secure traversal helper deliberately wraps a missing
                # component.  A missing optional default root is an empty
                # inventory, not a storage failure; an existing unsafe path
                # still fails closed below.
                try:
                    os.lstat(root)
                except FileNotFoundError:
                    continue
                except OSError:
                    pass
                raise RunStoreError("capacity inventory is unavailable") from error
            try:
                _private_dir(root_fd)
                names = os.listdir(root_fd)
                if len(names) > 4096:
                    raise RunStoreError("capacity inventory is too large")
                for name in names:
                    if _DIGEST.fullmatch(name) is None:
                        continue
                    visited += 1
                    if visited > 4096:
                        raise RunStoreError("capacity inventory is too large")
                    try:
                        namespace_fd = os.open(name, _DIR_FLAGS, dir_fd=root_fd)
                    except FileNotFoundError:
                        continue
                    except OSError as error:
                        raise RunStoreError("capacity inventory is unavailable") from error
                    try:
                        _private_dir(namespace_fd)
                        try:
                            metadata = os.stat(_RESERVATIONS_NAME, dir_fd=namespace_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            continue
                        _file_metadata(metadata)
                        found.append(root / name / _RESERVATIONS_NAME)
                    finally:
                        os.close(namespace_fd)
            finally:
                os.close(root_fd)
        return tuple(sorted(found, key=os.fspath))

    def _prepare_shared_capacity(self, *, immutable: bool = True) -> None:
        """Require the operator-attested shared pool before local creation."""

        if self._capacity_root is None:
            return
        try:
            os.lstat(self._capacity_root / _CAPACITY_NAME)
        except FileNotFoundError as error:
            raise RunConflict("shared capacity migration required") from error
        except OSError as error:
            raise RunStoreError("shared capacity storage is unavailable") from error
        with self._capacity_read_connection(immutable=immutable) as capacity:
            self._capacity_schema(capacity)
            self._require_capacity_ready(capacity)

    def preflight_bound_capacity_store(
        self, *, immutable: bool | None = None, skip_empty_unregistered: bool = False
    ) -> bool:
        """Verify shared membership using the store's read mode by default."""

        if self._capacity_root is None:
            return True
        if immutable is None:
            immutable = not self._recover_reads
        self._prepare_shared_capacity(immutable=immutable)
        with self._capacity_read_connection(immutable=immutable) as capacity:
            self._capacity_schema(capacity)
            self._require_capacity_ready(capacity)
            binding = self._capacity_store_row(capacity)
            if binding == self._capacity_store_binding():
                return True
            if (
                not skip_empty_unregistered
                or binding is not None
                or self.checkout_dir != self._capacity_scope
                or self._checkout_identity != self._capacity_scope_identity
            ):
                raise RunConflict("shared capacity store is not registered for retirement")
        try:
            with self._reservation_connection(read_only=True, allow_journal=not immutable) as local:
                self._reservation_schema(local, allow_migration=False)
                if (
                    local.execute("SELECT 1 FROM requests UNION ALL SELECT 1 FROM tombstones LIMIT 1").fetchone()
                    is None
                ):
                    return False
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "reservation index is malformed") from error
        raise RunConflict("shared capacity store is not registered for retirement")

    def imported_capacity_snapshot(
        self,
        *,
        request_id: str | None = None,
        run_id: str | None = None,
        immutable: bool = True,
    ) -> str | None:
        """Return the snapshot for an authorized import, or None if no selection matches.

        A store-only check or a tombstone has no reservation snapshot. Both use
        the caller's snapshot after authenticating the migration and store bindings.
        Runtime reads can recover a rollback journal. Immutable previews reject journals.
        """

        if self._capacity_root is None:
            return None
        try:
            os.lstat(self._capacity_root / _CAPACITY_NAME)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise RunStoreError("shared capacity storage is unavailable") from error

        snapshot = self.snapshot_sha256
        with self._capacity_read_connection(immutable=immutable) as capacity:
            capacity.execute("BEGIN")
            self._capacity_schema(capacity)
            state, inventory_digest = capacity.execute(
                "SELECT state, inventory_digest FROM migration WHERE singleton = 1"
            ).fetchone()
            if state != "ready":
                return None
            binding = self._capacity_store_row(capacity)
            if binding is None or binding[7] != self._capacity_scope_key:
                return None
            receipt = capacity.execute(
                "SELECT inventory_digest FROM imports WHERE store_key = ?",
                (self._capacity_store_key,),
            ).fetchone()
            if receipt is None and self.checkout_dir == self._capacity_scope:
                return None
            if inventory_digest is None or receipt != (inventory_digest,) or binding != self._capacity_store_binding():
                raise RunIntegrityError("imported capacity store binding changed")
            if request_id is not None or run_id is not None:
                selector = (self._capacity_store_key, request_id, run_id)
                reservation = capacity.execute(
                    """SELECT snapshot_sha256 FROM requests WHERE store_key = ? AND (request_id = ? OR run_id = ?)
                       UNION ALL
                       SELECT NULL FROM tombstones WHERE store_key = ? AND (request_id = ? OR run_id = ?)
                       LIMIT 2""",
                    (*selector, *selector),
                ).fetchall()
                if not reservation:
                    return None
                if len(reservation) != 1:
                    raise RunIntegrityError("imported capacity reservation is ambiguous")
                if reservation[0][0] is not None:
                    try:
                        snapshot = _digest(reservation[0][0], "snapshot_sha256")
                    except ValueError as error:
                        raise RunIntegrityError("imported capacity reservation snapshot is malformed") from error

        try:
            with self._reservation_connection(read_only=True, recover_journal=not immutable) as local:
                self._reservation_schema(local, allow_migration=False)
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "reservation index is malformed") from error
        return snapshot

    @staticmethod
    def _require_capacity_ready(db: sqlite3.Connection) -> None:
        state = db.execute("SELECT state FROM migration WHERE singleton = 1").fetchone()
        if state != ("ready",):
            raise RunConflict("shared capacity migration required")

    @staticmethod
    def _inventory_sidecars(namespace_fd: int, *, captured: bool = False) -> None:
        """Reject every SQLite recovery sidecar during immutable inspection."""

        for suffix in ("-journal", "-wal", "-shm"):
            try:
                os.stat(
                    _RESERVATIONS_NAME + suffix,
                    dir_fd=namespace_fd,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                continue
            except OSError as error:
                raise RunStoreError("capacity inventory is unavailable") from error
            if captured:
                raise RunIntegrityError("capacity inventory sidecar changed")
            raise RunStoreBusy("capacity inventory has pending SQLite recovery")

    @classmethod
    def _inventory_image(
        cls,
        state_root: Path,
        checkout_key: str,
        store_key: str,
    ) -> tuple[bytes, tuple[int, int], os.stat_result]:
        """Capture one bounded database image and authenticate it after capture."""

        root_fd = namespace_fd = file_fd = reopened_root_fd = reopened_namespace_fd = -1
        try:
            root_fd = open_directory_no_symlinks(state_root)
            _private_dir(root_fd)
            namespace_fd = os.open(checkout_key, _DIR_FLAGS, dir_fd=root_fd)
            _private_dir(namespace_fd)
            cls._inventory_sidecars(namespace_fd)
            file_fd = os.open(_RESERVATIONS_NAME, _OPEN_FLAGS, dir_fd=namespace_fd)
            before = os.fstat(file_fd)
            _file_metadata(before)
            if before.st_size > _MAX_SQLITE_IMAGE_BYTES:
                raise RunCapacityExceeded("capacity inventory database image is too large")
            chunks: list[bytes] = []
            remaining = _MAX_SQLITE_IMAGE_BYTES + 1
            while remaining:
                chunk = os.read(file_fd, min(1024 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            if remaining == 0:
                raise RunCapacityExceeded("capacity inventory database image is too large")
            image = b"".join(chunks)
            cls._capacity_migration_checkpoint("inventory_image", store_key)
            after = os.fstat(file_fd)
            current = os.stat(
                _RESERVATIONS_NAME,
                dir_fd=namespace_fd,
                follow_symlinks=False,
            )
            try:
                for metadata in (after, current):
                    _file_metadata(metadata)
            except RunStoreError as error:
                raise RunIntegrityError("capacity inventory database changed") from error
            stable_fields = (
                "st_dev",
                "st_ino",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
            )
            if any(
                getattr(metadata, field) != getattr(before, field)
                for metadata in (after, current)
                for field in stable_fields
            ):
                raise RunIntegrityError("capacity inventory database changed")
            try:
                reopened_root_fd = open_directory_no_symlinks(state_root)
                _private_dir(reopened_root_fd)
                reopened_namespace_fd = os.open(checkout_key, _DIR_FLAGS, dir_fd=reopened_root_fd)
                _private_dir(reopened_namespace_fd)
                if _identity(os.fstat(reopened_root_fd)) != _identity(os.fstat(root_fd)) or _identity(
                    os.fstat(reopened_namespace_fd)
                ) != _identity(os.fstat(namespace_fd)):
                    raise RunIntegrityError("capacity inventory state root changed")
            except (OSError, SecureDirectoryError, RunStoreError) as error:
                raise RunIntegrityError("capacity inventory state root changed") from error
            cls._inventory_sidecars(namespace_fd, captured=True)
            return image, _identity(before), before
        except RunStoreError, RunCapacityExceeded:
            raise
        except (OSError, SecureDirectoryError) as error:
            raise RunStoreError("capacity inventory is unavailable") from error
        finally:
            for fd in (file_fd, namespace_fd, root_fd, reopened_namespace_fd, reopened_root_fd):
                if fd >= 0:
                    os.close(fd)

    @staticmethod
    def _sqlite_value(value: object) -> tuple[str, object]:
        if value is None:
            return ("null", "")
        if isinstance(value, int):
            return ("integer", str(value))
        if isinstance(value, float):
            if not math.isfinite(value):
                raise RunIntegrityError("capacity inventory is malformed")
            return ("real", value.hex())
        if isinstance(value, str):
            return ("text", value)
        if isinstance(value, bytes):
            return ("blob", value.hex())
        raise RunIntegrityError("capacity inventory is malformed")

    @classmethod
    def _inspect_inventory_image(
        cls,
        image: bytes,
        *,
        checkout_key: str,
        checkout_identity: tuple[int, int],
    ) -> dict[str, object]:
        """Validate and fingerprint SQLite semantics from the captured image only."""

        db = sqlite3.connect(":memory:", isolation_level=None, timeout=0.0)
        try:
            deserialize = getattr(db, "deserialize", None)
            if not callable(deserialize):
                raise RunStoreError("SQLite capacity image inspection is unavailable")
            try:
                deserialize(image)
                db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _MAX_SEMANTIC_BYTES + 1)
                db.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 64)
                db.execute("PRAGMA trusted_schema = OFF")
                db.execute("PRAGMA ignore_check_constraints = ON")
                db.execute("PRAGMA query_only = ON")
                vm_steps_remaining = _MAX_INVENTORY_VM_STEPS

                def bounded_vm() -> int:
                    nonlocal vm_steps_remaining
                    vm_steps_remaining -= 1_000
                    return int(vm_steps_remaining <= 0)

                db.set_progress_handler(bounded_vm, 1_000)
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version not in (1, 2, 3, 4):
                    raise RunIntegrityError("reservation schema migration required")
                schema_cursor = db.execute(
                    "SELECT type, name, tbl_name, sql FROM sqlite_schema LIMIT ?",
                    (_MAX_INVENTORY_SCHEMA_OBJECTS + 1,),
                )
                semantic_bytes = 0

                def bounded_value(value: object) -> tuple[str, object]:
                    nonlocal semantic_bytes
                    if isinstance(value, str):
                        if len(value) > _MAX_SEMANTIC_BYTES:
                            raise RunCapacityExceeded("capacity inventory semantic value is too large")
                        size = len(value.encode("utf-8"))
                    elif isinstance(value, bytes):
                        size = 2 * len(value)
                    else:
                        size = 128
                    semantic_bytes += size + 32
                    if semantic_bytes > _MAX_SEMANTIC_BYTES:
                        raise RunCapacityExceeded("capacity inventory semantic data is too large")
                    return cls._sqlite_value(value)

                expected_columns = {
                    "binding": (
                        ("singleton", "INTEGER"),
                        ("checkout_key", "TEXT"),
                        ("checkout_dev", "TEXT"),
                        ("checkout_ino", "TEXT"),
                        ("snapshot_sha256", "TEXT"),
                    ),
                    "requests": (
                        ("request_id", "TEXT"),
                        ("run_id", "TEXT"),
                        ("plan_sha256", "TEXT"),
                        ("policy_sha256", "TEXT"),
                    )
                    + (("snapshot_sha256", "TEXT"),) * int(version >= 2)
                    + (
                        (
                            ("created_at_ns", "INTEGER"),
                            ("retention_state", "TEXT"),
                            ("retention_digest", "TEXT"),
                        )
                        if version >= 3
                        else ()
                    ),
                    "tombstones": (
                        ("request_id", "TEXT"),
                        ("run_id", "TEXT"),
                        ("retired_at_ns", "INTEGER"),
                        ("retirement_digest", "TEXT"),
                    ),
                    "capacity_binding": (
                        ("singleton", "INTEGER"),
                        ("root_path", "TEXT"),
                        ("root_dev", "TEXT"),
                        ("root_ino", "TEXT"),
                        ("scope_path", "TEXT"),
                        ("scope_dev", "TEXT"),
                        ("scope_ino", "TEXT"),
                        ("store_key", "TEXT"),
                    ),
                }
                expected_tables = {"binding", "requests"}
                if version >= 3:
                    expected_tables.add("tombstones")
                if version >= 4:
                    expected_tables.add("capacity_binding")
                row_limits = {
                    "binding": 1,
                    "requests": _MAX_RESERVATIONS,
                    "tombstones": _MAX_TOMBSTONES,
                    "capacity_binding": 1,
                }
                expected_primary_keys = {
                    "binding": {"singleton": 1},
                    "requests": {"request_id": 1},
                    "tombstones": {"request_id": 1},
                    "capacity_binding": {"singleton": 1},
                }
                expected_unique_indexes = {
                    "binding": (),
                    "requests": (("pk", "request_id"), ("u", "run_id")),
                    "tombstones": (("pk", "request_id"), ("u", "run_id")),
                    "capacity_binding": (),
                }
                schema: list[tuple[object, ...]] = []
                schema_semantic: list[tuple[tuple[str, object], ...]] = []
                table_names: set[str] = set()
                for schema_row in schema_cursor:
                    if len(schema) == _MAX_INVENTORY_SCHEMA_OBJECTS:
                        raise RunCapacityExceeded("capacity inventory schema is too large")
                    item_type, name, table_name, sql = schema_row
                    if not all(isinstance(value, str) for value in (item_type, name, table_name)) or (
                        sql is not None and not isinstance(sql, str)
                    ):
                        raise RunIntegrityError("capacity inventory is malformed")
                    if item_type == "table":
                        if name not in expected_tables or table_name != name:
                            raise RunIntegrityError("capacity inventory has unexpected schema")
                        if sql is None or sql.lstrip().upper().startswith("CREATE VIRTUAL TABLE"):
                            raise RunIntegrityError("capacity inventory is malformed")
                        check_clauses = re.findall(
                            r"\bCHECK\s*\((?:[^()]|\([^()]*\))*\)",
                            sql,
                            flags=re.IGNORECASE,
                        )
                        if len(check_clauses) != len(re.findall(r"\bCHECK\b", sql, flags=re.IGNORECASE)):
                            raise RunIntegrityError("capacity inventory has unexpected schema")
                        normalized_checks = {re.sub(r"\s+", "", clause).upper() for clause in check_clauses}
                        approved_checks: set[str] = set()
                        if name == "capacity_binding":
                            approved_checks.add("CHECK(SINGLETON=1)")
                        if name == "requests" and version >= 3:
                            approved_checks.add("CHECK(RETENTION_STATEIN('ACTIVE','DELETING'))")
                        if name == "binding":
                            # Pre-retention indexes did not consistently carry
                            # the later singleton CHECK. The authenticated row
                            # validation below still requires singleton == 1.
                            approved_check_sets = (
                                set(),
                                {"CHECK(SINGLETON=1)"},
                            )
                        else:
                            approved_check_sets = (approved_checks,)
                        if normalized_checks not in approved_check_sets:
                            raise RunIntegrityError("capacity inventory has unexpected schema")
                        if re.search(
                            r"\b(?:COLLATE|ON\s+CONFLICT|STRICT|WITHOUT\s+ROWID)\b",
                            sql,
                            flags=re.IGNORECASE,
                        ):
                            raise RunIntegrityError("capacity inventory has unexpected schema")
                        table_names.add(name)
                    elif item_type == "index":
                        if (
                            table_name not in expected_tables
                            or sql is not None
                            or not name.startswith("sqlite_autoindex_")
                        ):
                            raise RunIntegrityError("capacity inventory has unexpected schema")
                    else:
                        raise RunIntegrityError("capacity inventory has unexpected schema")
                    schema.append(schema_row)
                schema.sort(key=lambda row: tuple("" if value is None else str(value) for value in row))
                schema_semantic.extend(tuple(bounded_value(value) for value in schema_row) for schema_row in schema)
                if table_names != expected_tables:
                    raise RunIntegrityError("capacity inventory has incomplete schema")
                for table_name in sorted(table_names):
                    columns = db.execute(f'PRAGMA table_xinfo("{table_name}")').fetchall()
                    expected = expected_columns[table_name]
                    observed = tuple((row[1], str(row[2]).upper()) for row in columns)
                    if observed != expected or any(row[6] != 0 for row in columns):
                        raise RunIntegrityError("capacity inventory has unexpected schema")
                    primary_keys = expected_primary_keys[table_name]
                    for cid, name, _type, not_null, default, primary_key, hidden in columns:
                        if cid < 0 or hidden != 0 or primary_key != primary_keys.get(name, 0) or not_null not in (0, 1):
                            raise RunIntegrityError("capacity inventory has unexpected schema")
                        allowed_not_null = {1}
                        if name in primary_keys or table_name == "binding":
                            # Historical v1-v3 fixtures and indexes predate the
                            # explicit NOT NULL binding clauses. Their value
                            # validation below still requires a complete row.
                            allowed_not_null.add(0)
                        if table_name == "requests" and name == "retention_digest":
                            # The retention digest is intentionally absent for
                            # active reservations and populated only while a
                            # retirement is in progress.
                            allowed_not_null.add(0)
                        if not_null not in allowed_not_null:
                            raise RunIntegrityError("capacity inventory has unexpected schema")
                        allowed_defaults: set[str | None] = {None}
                        if table_name == "requests" and name == "created_at_ns":
                            allowed_defaults.add("0")
                        if table_name == "requests" and name == "retention_state":
                            allowed_defaults.add("'active'")
                        normalized_default = None if default is None else re.sub(r"\s+", "", str(default)).lower()
                        if normalized_default not in allowed_defaults:
                            raise RunIntegrityError("capacity inventory has unexpected schema")
                    if db.execute(f'PRAGMA foreign_key_list("{table_name}")').fetchone() is not None:
                        raise RunIntegrityError("capacity inventory has unexpected schema")
                    observed_indexes: list[tuple[str, str]] = []
                    for index_row in db.execute(f'PRAGMA index_list("{table_name}")'):
                        _seq, index_name, unique, origin, partial = index_row[:5]
                        if not isinstance(index_name, str) or unique != 1 or origin not in {"pk", "u"} or partial != 0:
                            raise RunIntegrityError("capacity inventory has unexpected schema")
                        key_columns = []
                        for index_column in db.execute(f'PRAGMA index_xinfo("{index_name}")'):
                            _seqno, cid, column_name, descending, collation, key = index_column[:6]
                            if key == 0:
                                if cid != -1:
                                    raise RunIntegrityError("capacity inventory has unexpected schema")
                                continue
                            if (
                                cid < 0
                                or not isinstance(column_name, str)
                                or descending != 0
                                or str(collation).upper() != "BINARY"
                            ):
                                raise RunIntegrityError("capacity inventory has unexpected schema")
                            key_columns.append(column_name)
                        if len(key_columns) != 1:
                            raise RunIntegrityError("capacity inventory has unexpected schema")
                        observed_indexes.append((origin, key_columns[0]))
                    if tuple(sorted(observed_indexes)) != tuple(sorted(expected_unique_indexes[table_name])):
                        raise RunIntegrityError("capacity inventory has unexpected schema")
                if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                    raise RunIntegrityError("capacity inventory integrity check failed")
                binding = db.execute(
                    "SELECT singleton, checkout_key, checkout_dev, checkout_ino, snapshot_sha256 FROM binding LIMIT 2"
                ).fetchall()
                if (
                    len(binding) != 1
                    or binding[0][0] != 1
                    or binding[0][1:4]
                    != (
                        checkout_key,
                        str(checkout_identity[0]),
                        str(checkout_identity[1]),
                    )
                    or not isinstance(binding[0][4], str)
                    or _DIGEST.fullmatch(binding[0][4]) is None
                ):
                    raise RunIntegrityError("reservation checkout binding changed")
                capacity_binding = None
                if version == 4:
                    saved_bindings = db.execute(
                        """SELECT singleton, root_path, root_dev, root_ino,
                                  scope_path, scope_dev, scope_ino, store_key
                           FROM capacity_binding LIMIT 2"""
                    ).fetchall()
                    if len(saved_bindings) != 1 or saved_bindings[0][0] != 1:
                        raise RunIntegrityError("capacity inventory binding changed")
                    capacity_binding = saved_bindings[0][1:]
                tables: list[tuple[str, list[tuple[tuple[str, object], ...]]]] = []
                counts: dict[str, int] = {}
                deleting_count = 0
                seen_identifiers: set[str] = set()
                for name in sorted(table_names):
                    rows: list[tuple[tuple[str, object], ...]] = []
                    column_list = ", ".join(f'"{column_name}"' for column_name, _column_type in expected_columns[name])
                    # Both identifiers come from the closed expected schema above;
                    # table_names is checked against expected_tables before this query.
                    for row in db.execute(
                        f'SELECT {column_list} FROM "{name}" LIMIT ?',  # noqa: S608
                        (row_limits[name] + 1,),
                    ):
                        if len(rows) == row_limits[name]:
                            raise RunCapacityExceeded("capacity inventory row limit exceeded")
                        rows.append(tuple(bounded_value(value) for value in row))
                        if name == "requests":
                            # Validate legacy rows with the same defaults the schema upgrade supplies.
                            snapshot = row[4] if version >= 2 else binding[0][4]
                            created, retention_state, retention_digest = (
                                row[5:] if version >= 3 else (0, "active", None)
                            )
                            _validate_capacity_request((*row[:4], snapshot, created, retention_state, retention_digest))
                            deleting_count += int(retention_state == "deleting")
                        elif name == "tombstones":
                            _validate_capacity_tombstone(row)
                        else:
                            continue
                        request_id, run_id = row[:2]
                        # Both identifier columns must resolve to a single row in this namespace.
                        if request_id in seen_identifiers or run_id in seen_identifiers:
                            raise RunIntegrityError("saved reservation or tombstone identifier is ambiguous")
                        seen_identifiers.update((request_id, run_id))
                    counts[name] = len(rows)
                    rows.sort(key=lambda row: json.dumps(row, separators=(",", ":")))
                    tables.append((name, rows))
                semantic = {
                    "user_version": version,
                    "schema": schema_semantic,
                    "tables": tables,
                }
                semantic_json = json.dumps(
                    semantic,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                if len(semantic_json) > _MAX_SEMANTIC_BYTES:
                    raise RunCapacityExceeded("capacity inventory semantic data is too large")
                semantic_sha256 = hashlib.sha256(semantic_json).hexdigest()
                request_count = counts["requests"]
                tombstone_count = counts.get("tombstones", 0)
            except MemoryError as error:
                raise RunCapacityExceeded("capacity inventory exceeds memory budget") from error
            except sqlite3.Error as error:
                if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_TOOBIG:
                    raise RunCapacityExceeded("capacity inventory semantic data is too large") from error
                if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
                    raise RunCapacityExceeded("capacity inventory inspection work limit exceeded") from error
                raise _sqlite_failure(error, "capacity inventory is malformed") from error
        finally:
            db.set_progress_handler(None, 0)
            db.close()
        return {
            "version": version,
            "capacity_binding": capacity_binding,
            "snapshot_sha256": binding[0][4],
            "semantic_sha256": semantic_sha256,
            "request_count": request_count,
            "tombstone_count": tombstone_count,
            "deleting_count": deleting_count,
        }

    @staticmethod
    def _public_capacity_inventory(
        canonical: Sequence[Mapping[str, object]],
    ) -> tuple[dict[str, object], ...]:
        return tuple({key: value for key, value in item.items() if not key.startswith("_")} for item in canonical)

    @classmethod
    def _canonical_capacity_inventory(
        cls, capacity_root: Path, inventory: Sequence[Mapping[str, object]]
    ) -> tuple[dict[str, object], ...]:
        if len(inventory) > 256:
            raise RunCapacityExceeded("capacity inventory exceeds 256 stores")
        canonical: list[dict[str, object]] = []
        total_image_bytes = 0
        for raw in inventory:
            if not isinstance(raw, Mapping):
                raise ValueError("capacity inventory entries must be mappings")
            state_root = _absolute_path(raw.get("state_root"), "state_root")
            checkout_root = _absolute_path(raw.get("checkout_root"), "checkout_root")
            capacity_scope = _absolute_path(raw.get("capacity_scope"), "capacity_scope")
            identities: list[tuple[int, int]] = []
            for path, private in ((state_root, True), (checkout_root, False), (capacity_scope, False)):
                try:
                    fd = open_directory_no_symlinks(path)
                    try:
                        if private:
                            _private_dir(fd)
                        identities.append(_identity(os.fstat(fd)))
                    finally:
                        os.close(fd)
                except (OSError, SecureDirectoryError) as error:
                    raise RunStoreError("capacity inventory is unavailable") from error
            checkout_key = hashlib.sha256(os.fsencode(checkout_root)).hexdigest()
            store_key = hashlib.sha256(os.fsencode(state_root) + b"\0" + checkout_key.encode("ascii")).hexdigest()
            image, database_identity, _metadata = cls._inventory_image(
                state_root,
                checkout_key,
                store_key,
            )
            total_image_bytes += len(image)
            if total_image_bytes > _MAX_TOTAL_SQLITE_IMAGE_BYTES:
                raise RunCapacityExceeded("capacity inventory images exceed total size limit")
            inspected = cls._inspect_inventory_image(
                image,
                checkout_key=checkout_key,
                checkout_identity=identities[1],
            )
            if inspected["version"] == 4:
                # An existing shared store cannot be rebound by migration.
                try:
                    fd = open_directory_no_symlinks(capacity_root)
                    try:
                        _private_dir(fd)
                        capacity_identity = _identity(os.fstat(fd))
                    finally:
                        os.close(fd)
                except (OSError, SecureDirectoryError) as error:
                    raise RunIntegrityError("capacity inventory binding changed") from error
                if inspected["capacity_binding"] != (
                    os.fspath(capacity_root),
                    str(capacity_identity[0]),
                    str(capacity_identity[1]),
                    os.fspath(capacity_scope),
                    str(identities[2][0]),
                    str(identities[2][1]),
                    store_key,
                ):
                    raise RunIntegrityError("capacity inventory binding changed")
            for path, expected in zip((state_root, checkout_root, capacity_scope), identities, strict=True):
                try:
                    fd = open_directory_no_symlinks(path)
                    try:
                        if path == state_root:
                            _private_dir(fd)
                        if _identity(os.fstat(fd)) != expected:
                            raise RunIntegrityError("capacity inventory path binding changed")
                    finally:
                        os.close(fd)
                except (OSError, SecureDirectoryError) as error:
                    raise RunIntegrityError("capacity inventory path binding changed") from error
            canonical.append(
                {
                    "state_root": os.fspath(state_root),
                    "state_dev": str(identities[0][0]),
                    "state_ino": str(identities[0][1]),
                    "checkout_root": os.fspath(checkout_root),
                    "checkout_key": checkout_key,
                    "checkout_dev": str(identities[1][0]),
                    "checkout_ino": str(identities[1][1]),
                    "snapshot_sha256": inspected["snapshot_sha256"],
                    "capacity_scope": os.fspath(capacity_scope),
                    "capacity_scope_key": hashlib.sha256(
                        f"{identities[2][0]}:{identities[2][1]}".encode("ascii")
                    ).hexdigest(),
                    "capacity_scope_dev": str(identities[2][0]),
                    "capacity_scope_ino": str(identities[2][1]),
                    "database_dev": str(database_identity[0]),
                    "database_ino": str(database_identity[1]),
                    "database_sha256": hashlib.sha256(image).hexdigest(),
                    "_database_image": image,
                    "_database_version": inspected["version"],
                    "_database_semantic_sha256": inspected["semantic_sha256"],
                    "_request_count": inspected["request_count"],
                    "_tombstone_count": inspected["tombstone_count"],
                    "_deleting_count": inspected["deleting_count"],
                }
            )
        canonical.sort(key=lambda item: (str(item["state_root"]), str(item["checkout_key"])))
        keys = [(item["state_root"], item["checkout_key"]) for item in canonical]
        if len(keys) != len(set(keys)):
            raise ValueError("capacity inventory contains duplicate stores")
        database_ids = [(item["database_dev"], item["database_ino"]) for item in canonical]
        if len(database_ids) != len(set(database_ids)):
            raise ValueError("capacity inventory contains duplicate stores")
        return tuple(canonical)

    @classmethod
    def _validate_capacity_inventory_bounds(cls, canonical: Sequence[Mapping[str, object]]) -> None:
        """Reject an aggregate legacy inventory before creating or mutating the pool."""

        requests_by_scope: dict[str, int] = {}
        tombstones_by_scope: dict[str, int] = {}
        for item in canonical:
            request_count = item.get("_request_count")
            tombstone_count = item.get("_tombstone_count")
            deleting_count = item.get("_deleting_count")
            if (
                not isinstance(request_count, int)
                or not isinstance(tombstone_count, int)
                or not isinstance(deleting_count, int)
            ):
                raise RunIntegrityError("capacity inventory is malformed")
            scope_key = str(item["capacity_scope_key"])
            requests_by_scope[scope_key] = requests_by_scope.get(scope_key, 0) + request_count
            tombstones_by_scope[scope_key] = tombstones_by_scope.get(scope_key, 0) + tombstone_count + deleting_count
            if requests_by_scope[scope_key] > _MAX_RESERVATIONS:
                raise RunCapacityExceeded("shared reservation capacity exceeded")
            if tombstones_by_scope[scope_key] > _MAX_TOMBSTONES:
                raise RunCapacityExceeded("shared tombstone capacity exceeded")

    @classmethod
    def _validate_saved_capacity_manifest(
        cls,
        saved_digest: str,
        saved_entries: Sequence[tuple[object, ...]],
        inventory: Sequence[Mapping[str, object]],
    ) -> tuple[dict[str, object], ...]:
        """Authenticate the durable retry manifest without rehashing upgraded databases."""

        manifest_keys = {
            "state_root",
            "state_dev",
            "state_ino",
            "checkout_root",
            "checkout_key",
            "checkout_dev",
            "checkout_ino",
            "snapshot_sha256",
            "capacity_scope",
            "capacity_scope_key",
            "capacity_scope_dev",
            "capacity_scope_ino",
            "database_dev",
            "database_ino",
            "database_sha256",
        }
        canonical: list[dict[str, object]] = []
        seen_stores: set[tuple[str, str]] = set()
        seen_databases: set[tuple[str, str]] = set()
        for expected_ordinal, row in enumerate(saved_entries):
            if len(row) != 5:
                raise RunIntegrityError("invalid capacity migration manifest")
            store_key, entry_digest, ordinal, manifest_json, entry_state = row
            if (
                not isinstance(store_key, str)
                or _DIGEST.fullmatch(store_key) is None
                or entry_digest != saved_digest
                or ordinal != expected_ordinal
                or entry_state not in {"pending", "imported"}
                or not isinstance(manifest_json, str)
                or len(manifest_json.encode("utf-8")) > _MAX_EVIDENCE_BYTES
            ):
                raise RunIntegrityError("invalid capacity migration manifest")
            try:
                item = json.loads(
                    manifest_json,
                    object_pairs_hook=_pairs_no_duplicates,
                    parse_constant=_bad_constant,
                )
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as error:
                raise RunIntegrityError("invalid capacity migration manifest") from error
            if not isinstance(item, dict) or set(item) != manifest_keys:
                raise RunIntegrityError("invalid capacity migration manifest")
            if any(not isinstance(item[key], str) for key in manifest_keys):
                raise RunIntegrityError("invalid capacity migration manifest")
            for key in ("state_root", "checkout_root", "capacity_scope"):
                if os.fspath(_absolute_path(item[key], key)) != item[key]:
                    raise RunIntegrityError("invalid capacity migration manifest")
            for key in (
                "state_dev",
                "state_ino",
                "checkout_dev",
                "checkout_ino",
                "capacity_scope_dev",
                "capacity_scope_ino",
                "database_dev",
                "database_ino",
            ):
                try:
                    number = int(item[key])
                except ValueError as error:
                    raise RunIntegrityError("invalid capacity migration manifest") from error
                if number < 0 or str(number) != item[key]:
                    raise RunIntegrityError("invalid capacity migration manifest")
            for key in (
                "checkout_key",
                "snapshot_sha256",
                "capacity_scope_key",
                "database_sha256",
            ):
                if _DIGEST.fullmatch(item[key]) is None:
                    raise RunIntegrityError("invalid capacity migration manifest")
            checkout_key = hashlib.sha256(os.fsencode(item["checkout_root"])).hexdigest()
            scope_key = hashlib.sha256(
                f"{item['capacity_scope_dev']}:{item['capacity_scope_ino']}".encode("ascii")
            ).hexdigest()
            computed_store_key = hashlib.sha256(
                os.fsencode(item["state_root"]) + b"\0" + checkout_key.encode("ascii")
            ).hexdigest()
            if (
                item["checkout_key"] != checkout_key
                or item["capacity_scope_key"] != scope_key
                or store_key != computed_store_key
            ):
                raise RunIntegrityError("invalid capacity migration manifest")
            logical = (item["state_root"], item["checkout_key"])
            physical = (item["database_dev"], item["database_ino"])
            if logical in seen_stores or physical in seen_databases:
                raise RunIntegrityError("invalid capacity migration manifest")
            seen_stores.add(logical)
            seen_databases.add(physical)
            item["_store_key"] = store_key
            item["_entry_state"] = entry_state
            canonical.append(item)
        public = tuple({key: value for key, value in item.items() if not key.startswith("_")} for item in canonical)
        encoded = json.dumps(public, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if hashlib.sha256(encoded).hexdigest() != saved_digest:
            raise RunIntegrityError("invalid capacity migration manifest")
        supplied = sorted(
            (
                os.fspath(_absolute_path(raw.get("state_root"), "state_root")),
                os.fspath(_absolute_path(raw.get("checkout_root"), "checkout_root")),
                os.fspath(_absolute_path(raw.get("capacity_scope"), "capacity_scope")),
            )
            for raw in inventory
        )
        bound = sorted(
            (str(item["state_root"]), str(item["checkout_root"]), str(item["capacity_scope"])) for item in canonical
        )
        if supplied != bound:
            raise RunConflict("capacity inventory changed")
        return tuple(canonical)

    @classmethod
    def _expected_v4_inventory_semantic(
        cls, store: RunStore, item: Mapping[str, object], legacy_created_at_ns: int
    ) -> str:
        """Predict the exact v4 meaning of an attested image without a disk write."""

        image = item.get("_database_image")
        version = item.get("_database_version")
        if not isinstance(image, bytes) or version not in (1, 2, 3, 4):
            raise RunIntegrityError("invalid capacity migration inventory")
        if version == 4:
            return str(item["_database_semantic_sha256"])
        clone = sqlite3.connect(":memory:", isolation_level=None)
        try:
            clone.deserialize(image)
            store._reservation_schema(clone, allow_migration=True, legacy_created_at_ns=legacy_created_at_ns)
            upgraded = clone.serialize()
        except sqlite3.Error as error:
            raise RunIntegrityError("invalid capacity migration inventory") from error
        finally:
            clone.close()
        inspected = cls._inspect_inventory_image(
            upgraded,
            checkout_key=store.checkout_key,
            checkout_identity=store._checkout_identity,
        )
        if inspected["version"] != 4:
            raise RunIntegrityError("invalid capacity migration inventory")
        return str(inspected["semantic_sha256"])

    @classmethod
    def _capacity_progress_rows(
        cls,
        capacity: sqlite3.Connection,
        saved_digest: str,
        canonical: Sequence[Mapping[str, object]],
    ) -> dict[str, tuple[object, ...]]:
        """Require a one-to-one, original-image-bound progress row per store."""

        rows = capacity.execute(
            """SELECT store_key, inventory_digest, ordinal, original_dev, original_ino,
                      original_sha256, original_version, legacy_created_at_ns,
                      expected_v4_semantic_sha256, upgraded_dev, upgraded_ino, upgraded_sha256
               FROM migration_progress ORDER BY ordinal LIMIT ?""",
            (_MAX_JSON_ITEMS + 1,),
        ).fetchall()
        if len(rows) != len(canonical):
            raise RunIntegrityError("invalid capacity migration progress")
        progress: dict[str, tuple[object, ...]] = {}
        for ordinal, (row, item) in enumerate(zip(rows, canonical, strict=True)):
            key, digest, saved_ordinal, dev, ino, sha, version, timestamp, semantic, up_dev, up_ino, up_sha = row
            if (
                key != item["_store_key"]
                or digest != saved_digest
                or saved_ordinal != ordinal
                or (dev, ino, sha) != (item["database_dev"], item["database_ino"], item["database_sha256"])
                or type(version) is not int
                or version not in (1, 2, 3, 4)
                or type(timestamp) is not int
                or timestamp < 0
                or not isinstance(semantic, str)
                or _DIGEST.fullmatch(semantic) is None
                or ((up_dev is None) != (up_ino is None))
                or ((up_dev is None) != (up_sha is None))
            ):
                raise RunIntegrityError("invalid capacity migration progress")
            if up_dev is not None and (
                (up_dev, up_ino) != (dev, ino) or not isinstance(up_sha, str) or _DIGEST.fullmatch(up_sha) is None
            ):
                raise RunIntegrityError("invalid capacity migration progress")
            progress[str(key)] = row
        return progress

    @classmethod
    def _observe_migration_local(
        cls,
        store: RunStore,
        item: Mapping[str, object],
        progress: tuple[object, ...],
    ) -> dict[str, object]:
        """Authenticate a pending or imported local image against durable progress."""

        if store._capacity_root is None:
            raise RunIntegrityError("capacity migration store binding changed")
        current = cls._canonical_capacity_inventory(
            store._capacity_root,
            (
                {
                    "state_root": item["state_root"],
                    "checkout_root": item["checkout_root"],
                    "capacity_scope": item["capacity_scope"],
                },
            ),
        )[0]
        original_public = {key: value for key, value in item.items() if not key.startswith("_")}
        current_public = {key: value for key, value in current.items() if not key.startswith("_")}
        for key in original_public:
            if key != "database_sha256" and current_public[key] != original_public[key]:
                raise RunIntegrityError("capacity migration inventory changed")
        version = current["_database_version"]
        original_version = progress[6]
        if version == original_version and version != 4:
            if current["database_sha256"] != progress[5]:
                raise RunIntegrityError("capacity migration database changed")
            expected = cls._expected_v4_inventory_semantic(store, current, int(progress[7]))
        elif version == 4:
            if original_version == 4 and current["database_sha256"] != progress[5]:
                raise RunIntegrityError("capacity migration database changed")
            expected = current["_database_semantic_sha256"]
            if progress[11] is not None and current["database_sha256"] != progress[11]:
                raise RunIntegrityError("capacity migration upgraded database changed")
        else:
            raise RunIntegrityError("capacity migration database version changed")
        if expected != progress[8]:
            raise RunIntegrityError("capacity migration database meaning changed")
        return current

    @staticmethod
    def _validate_imported_capacity_content(
        capacity: sqlite3.Connection,
        store: RunStore,
        current: Mapping[str, object],
        digest: str,
    ) -> None:
        """Compare every imported pool row to the authenticated local image."""

        key = store._capacity_store_key
        image = current["_database_image"]
        if not isinstance(image, bytes):
            raise RunIntegrityError("invalid capacity migration inventory")
        local = sqlite3.connect(":memory:")
        try:
            local.deserialize(image)
            requests = local.execute(
                """SELECT request_id, run_id, plan_sha256, policy_sha256,
                          snapshot_sha256, created_at_ns,
                          CASE retention_state WHEN 'deleting' THEN 'retiring' ELSE 'active' END,
                          retention_digest FROM requests ORDER BY request_id"""
            ).fetchall()
            tombstones = local.execute(
                """SELECT request_id, run_id, retired_at_ns, retirement_digest
                   FROM tombstones ORDER BY request_id"""
            ).fetchall()
        finally:
            local.close()
        import_row = capacity.execute(
            """SELECT inventory_digest, request_count, tombstone_count
               FROM imports WHERE store_key = ?""",
            (key,),
        ).fetchall()
        pooled_requests = capacity.execute(
            """SELECT request_id, run_id, plan_sha256, policy_sha256,
                      snapshot_sha256, created_at_ns, state, retirement_digest
               FROM requests WHERE store_key = ? ORDER BY request_id""",
            (key,),
        ).fetchall()
        pooled_tombstones = capacity.execute(
            """SELECT request_id, run_id, retired_at_ns, retirement_digest
               FROM tombstones WHERE store_key = ? ORDER BY request_id""",
            (key,),
        ).fetchall()
        if (
            import_row != [(digest, len(requests), len(tombstones))]
            or store._capacity_store_row(capacity) != store._capacity_store_binding()
            or pooled_requests != requests
            or pooled_tombstones != tombstones
        ):
            raise RunIntegrityError("imported capacity content changed")

    @classmethod
    def capacity_migration_status(
        cls,
        capacity_root: Path | str,
        default_state_roots: Sequence[Path | str],
        inventory: Sequence[Mapping[str, object]] | None = None,
    ) -> dict[str, object]:
        """Inspect migration inputs without creating paths or recovering SQLite journals."""

        if len(default_state_roots) > 256 or (inventory is not None and len(inventory) > 256):
            raise RunCapacityExceeded("capacity inventory exceeds 256 stores")
        root = _absolute_path(capacity_root, "capacity_root")
        defaults = tuple(_absolute_path(item, "default_state_root") for item in default_state_roots)
        discovered = cls._reservation_files(tuple(dict.fromkeys(defaults)))
        canonical = cls._canonical_capacity_inventory(root, inventory or ())
        public_inventory = cls._public_capacity_inventory(canonical)
        supplied = {
            Path(str(item["state_root"])) / str(item["checkout_key"]) / _RESERVATIONS_NAME for item in public_inventory
        }
        missing = tuple(os.fspath(path) for path in discovered if path not in supplied)
        encoded = json.dumps(public_inventory, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(encoded).hexdigest() if not missing else None
        state = "absent"
        pool = root / _CAPACITY_NAME
        try:
            os.lstat(pool)
        except FileNotFoundError:
            pass
        except OSError as error:
            raise RunStoreError("shared capacity storage is unavailable") from error
        else:
            for suffix in ("-journal", "-wal", "-shm"):
                try:
                    os.lstat(Path(os.fspath(pool) + suffix))
                except FileNotFoundError:
                    continue
                except OSError as error:
                    raise RunStoreError("shared capacity storage is unavailable") from error
                raise RunStoreBusy("capacity index has pending SQLite recovery")
            root_fd = pool_fd = -1
            try:
                root_fd = open_directory_no_symlinks(root)
                _private_dir(root_fd)
                root_identity = _identity(os.fstat(root_fd))
                pool_fd = os.open(_CAPACITY_NAME, _OPEN_FLAGS, dir_fd=root_fd)
                pool_metadata = os.fstat(pool_fd)
                _file_metadata(pool_metadata)
                pool_identity = _identity(pool_metadata)
                if _identity(os.stat(_CAPACITY_NAME, dir_fd=root_fd, follow_symlinks=False)) != pool_identity:
                    raise RunIntegrityError("shared capacity index changed")
                uri = pool.as_uri() + "?mode=ro&immutable=1&nofollow=1"
                db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=0.0)
                try:
                    db.execute("PRAGMA trusted_schema = OFF")
                    version = db.execute("PRAGMA user_version").fetchone()[0]
                    if version == 0:
                        cls._check_empty_capacity_schema(db)
                    elif version not in (3, 4, 5):
                        raise RunIntegrityError("incompatible capacity schema")
                    else:
                        binding = db.execute("SELECT root_dev, root_ino FROM binding LIMIT 2").fetchall()
                        if binding != [(str(root_identity[0]), str(root_identity[1]))]:
                            raise RunIntegrityError("shared capacity binding changed")
                        row = db.execute("SELECT state, inventory_digest FROM migration WHERE singleton = 1").fetchone()
                        if (
                            row is None
                            or row[0] not in {"migrating", "ready", "failed"}
                            or (row[1] is not None and _DIGEST.fullmatch(row[1]) is None)
                        ):
                            raise RunIntegrityError("invalid shared capacity migration state")
                        state = row[0]
                finally:
                    db.close()
                    cls._check_sidecars(root_fd, _CAPACITY_NAME, allow_journal=False)
                if (
                    _identity(os.fstat(pool_fd)) != pool_identity
                    or _identity(os.stat(_CAPACITY_NAME, dir_fd=root_fd, follow_symlinks=False)) != pool_identity
                ):
                    raise RunIntegrityError("shared capacity index changed")
            except sqlite3.Error as error:
                raise _sqlite_failure(error, "capacity index is malformed") from error
            except (OSError, SecureDirectoryError) as error:
                raise RunStoreError("shared capacity storage is unavailable") from error
            finally:
                for fd in (pool_fd, root_fd):
                    if fd >= 0:
                        os.close(fd)
        return {
            "schema_version": "cops.capacity-migration/v1",
            "state": state,
            "capacity_root": os.fspath(root),
            "default_state_roots": [os.fspath(item) for item in defaults],
            "discovered_databases": [os.fspath(item) for item in discovered],
            "missing_inventory": list(missing),
            "inventory": list(public_inventory),
            "inventory_digest": digest,
        }

    @classmethod
    def _capacity_anchor(
        cls,
        capacity_root: Path | str,
        capacity_scope: Path | str,
    ) -> RunStore:
        """Build a non-local pool handle without creating a state namespace."""

        anchor = object.__new__(cls)
        anchor._capacity_root = None
        anchor._capacity_root_identity = None
        anchor._capacity_scope = None
        anchor._capacity_scope_identity = None
        try:
            anchor._set_capacity_root(_absolute_path(capacity_root, "capacity_root"))
            anchor._set_capacity_scope(_absolute_path(capacity_scope, "capacity_scope"))
        except (OSError, SecureDirectoryError) as error:
            raise RunStoreError("shared capacity storage is unavailable") from error
        return anchor

    def _pending_local_observation(
        self,
        store: tuple[object, ...],
        reservation: tuple[object, ...],
    ) -> str:
        """Prove whether a pending pool intent has exact durable local material."""

        (
            store_key,
            _state_root_sha256,
            state_root_path,
            state_dev,
            state_ino,
            checkout_key,
            checkout_dev,
            checkout_ino,
            scope_key,
            scope_dev,
            scope_ino,
        ) = store
        request_id, run_id, plan, policy, snapshot, created_at_ns = reservation
        if (
            not isinstance(store_key, str)
            or _DIGEST.fullmatch(store_key) is None
            or not isinstance(checkout_key, str)
            or _DIGEST.fullmatch(checkout_key) is None
            or scope_key != self._capacity_scope_key
            or (scope_dev, scope_ino)
            != (
                str(self._capacity_scope_identity[0]),
                str(self._capacity_scope_identity[1]),
            )
        ):
            raise RunIntegrityError("invalid pending reservation store binding")
        try:
            state_root = _absolute_path(state_root_path, "state_root")
        except (TypeError, ValueError) as error:
            raise RunIntegrityError("invalid pending reservation state root") from error

        root_fd = namespace_fd = file_fd = -1
        try:
            root_fd = open_directory_no_symlinks(state_root)
            _private_dir(root_fd)
            if _identity(os.fstat(root_fd)) != (int(str(state_dev)), int(str(state_ino))):
                raise RunIntegrityError("pending reservation state root changed")
            try:
                namespace_fd = os.open(checkout_key, _DIR_FLAGS, dir_fd=root_fd)
            except FileNotFoundError:
                return "headless"
            _private_dir(namespace_fd)
            try:
                file_fd = os.open(_RESERVATIONS_NAME, _OPEN_FLAGS, dir_fd=namespace_fd)
            except FileNotFoundError:
                return "headless"
            original = os.fstat(file_fd)
            _file_metadata(original)
            self._check_sidecars(namespace_fd, _RESERVATIONS_NAME, allow_journal=False)
            database = state_root / checkout_key / _RESERVATIONS_NAME
            uri = database.as_uri() + "?mode=ro&immutable=1&nofollow=1"
            db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=0.0)
            try:
                db.execute("PRAGMA trusted_schema = OFF")
                db.execute("PRAGMA query_only = ON")
                if db.execute("PRAGMA user_version").fetchone() != (4,):
                    raise RunIntegrityError("pending reservation local schema is incompatible")
                if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                    raise RunIntegrityError("pending reservation local index failed integrity checks")
                binding = db.execute(
                    "SELECT checkout_key, checkout_dev, checkout_ino, snapshot_sha256 FROM binding LIMIT 2"
                ).fetchall()
                if (
                    len(binding) != 1
                    or binding[0][:3] != (checkout_key, checkout_dev, checkout_ino)
                    or not isinstance(binding[0][3], str)
                    or _DIGEST.fullmatch(binding[0][3]) is None
                ):
                    raise RunIntegrityError("pending reservation checkout binding changed")
                capacity_binding = db.execute(
                    "SELECT root_path, root_dev, root_ino, scope_path, scope_dev, scope_ino, store_key "
                    "FROM capacity_binding LIMIT 2"
                ).fetchall()
                expected_capacity = (
                    os.fspath(self._capacity_root),
                    str(self._capacity_root_identity[0]),
                    str(self._capacity_root_identity[1]),
                    os.fspath(self._capacity_scope),
                    str(self._capacity_scope_identity[0]),
                    str(self._capacity_scope_identity[1]),
                    store_key,
                )
                if capacity_binding != [expected_capacity]:
                    raise RunIntegrityError("pending reservation capacity binding changed")
                tombstone = db.execute("SELECT run_id FROM tombstones WHERE request_id = ?", (request_id,)).fetchone()
                local = db.execute(
                    """SELECT run_id, plan_sha256, policy_sha256, snapshot_sha256,
                              created_at_ns, retention_state
                       FROM requests WHERE request_id = ?""",
                    (request_id,),
                ).fetchone()
                if tombstone is not None:
                    raise RunIntegrityError("pending reservation conflicts with local tombstone")
                if local is None:
                    return "headless"
                if local != (run_id, plan, policy, snapshot, created_at_ns, "active"):
                    raise RunIntegrityError("pending reservation differs from local reservation")
                return "materialized"
            finally:
                db.close()
                self._check_sidecars(namespace_fd, _RESERVATIONS_NAME, allow_journal=False)
                current = os.stat(_RESERVATIONS_NAME, dir_fd=namespace_fd, follow_symlinks=False)
                _file_metadata(current)
                if _identity(current) != _identity(original):
                    raise RunIntegrityError("pending reservation local index changed")
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "pending reservation local index is malformed") from error
        except (ValueError, OSError, SecureDirectoryError) as error:
            if isinstance(error, RunStoreError):
                raise
            raise RunStoreError("pending reservation local storage is unavailable") from error
        finally:
            for fd in (file_fd, namespace_fd, root_fd):
                if fd >= 0:
                    os.close(fd)

    def _capacity_pending_plan(self, before_ns: int) -> tuple[list[dict[str, object]], str | None]:
        if type(before_ns) is not int or before_ns < 0:
            raise ValueError("before_ns must be a non-negative integer")
        sqlite_before_ns = min(before_ns, (1 << 63) - 1)
        with self._capacity_read_connection() as capacity:
            self._capacity_schema(capacity)
            self._require_capacity_ready(capacity)
            rows = capacity.execute(
                """SELECT requests.store_key, requests.request_id, requests.run_id,
                          requests.plan_sha256, requests.policy_sha256,
                          requests.snapshot_sha256, requests.created_at_ns,
                          stores.state_root_sha256, stores.state_root_path,
                          stores.state_dev, stores.state_ino, stores.checkout_key,
                          stores.checkout_dev, stores.checkout_ino,
                          stores.capacity_scope_key, stores.capacity_scope_dev,
                          stores.capacity_scope_ino
                   FROM requests JOIN stores USING (store_key)
                   WHERE requests.state = 'pending'
                     AND stores.capacity_scope_key = ?
                     AND requests.created_at_ns < ?
                   ORDER BY requests.store_key, requests.request_id LIMIT ?""",
                (self._capacity_scope_key, sqlite_before_ns, _MAX_RESERVATIONS + 1),
            ).fetchall()
        if len(rows) > _MAX_RESERVATIONS:
            raise RunIntegrityError("pending reservation set exceeds the shared bound")
        entries: list[dict[str, object]] = []
        for row in rows:
            (
                store_key,
                request_id,
                run_id,
                plan,
                policy,
                snapshot,
                created_at_ns,
                *saved_store,
            ) = row
            if (
                not isinstance(request_id, str)
                or not request_id
                or not isinstance(run_id, str)
                or _RUN_ID.fullmatch(run_id) is None
                or any(
                    not isinstance(value, str) or _DIGEST.fullmatch(value) is None for value in (plan, policy, snapshot)
                )
                or type(created_at_ns) is not int
                or created_at_ns < 0
            ):
                raise RunIntegrityError("invalid pending reservation")
            store = (store_key, *saved_store)
            reservation = (request_id, run_id, plan, policy, snapshot, created_at_ns)
            classification = self._pending_local_observation(store, reservation)
            entries.append(
                {
                    "store": list(store),
                    "reservation": list(reservation),
                    "classification": classification,
                }
            )
        if not entries:
            return entries, None
        document = {
            "schema_version": "cops.capacity-pending-plan/v1",
            "capacity_root": os.fspath(self._capacity_root),
            "capacity_root_identity": list(self._capacity_root_identity),
            "capacity_scope": os.fspath(self._capacity_scope),
            "capacity_scope_identity": list(self._capacity_scope_identity),
            "capacity_scope_key": self._capacity_scope_key,
            "before_ns": before_ns,
            "entries": entries,
        }
        encoded = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return entries, hashlib.sha256(encoded).hexdigest()

    @classmethod
    def capacity_pending_status(
        cls,
        capacity_root: Path | str,
        capacity_scope: Path | str,
        *,
        before_ns: int,
    ) -> dict[str, object]:
        """Preview bounded stale pending intents without recovering SQLite state."""

        anchor = cls._capacity_anchor(capacity_root, capacity_scope)
        entries, plan_digest = anchor._capacity_pending_plan(before_ns)
        public_entries = []
        for entry in entries:
            request_id, run_id, _plan, _policy, _snapshot, created_at_ns = entry["reservation"]
            public_entries.append(
                {
                    "request_id_sha256": hashlib.sha256(str(request_id).encode("utf-8")).hexdigest(),
                    "run_id": run_id,
                    "created_at_ns": created_at_ns,
                    "classification": entry["classification"],
                }
            )
        return {
            "schema_version": "cops.capacity-pending/v1",
            "state": "actionable" if public_entries else "empty",
            "before_ns": before_ns,
            "pending": public_entries,
            "plan_digest": plan_digest,
        }

    @classmethod
    def reconcile_shared_capacity_pending(
        cls,
        capacity_root: Path | str,
        capacity_scope: Path | str,
        plan_digest: str,
        *,
        before_ns: int,
        quiesced: bool,
    ) -> dict[str, object]:
        """Promote or retire exactly one operator-reviewed pending-intent plan."""

        if quiesced is not True:
            raise ValueError("quiesced attestation is required")
        if type(before_ns) is not int or before_ns < 0:
            raise ValueError("before_ns must be a non-negative integer")
        sqlite_before_ns = min(before_ns, (1 << 63) - 1)
        expected_digest = _digest(plan_digest, "plan_digest")
        anchor = cls._capacity_anchor(capacity_root, capacity_scope)
        with anchor._capacity_read_connection() as capacity:
            anchor._capacity_schema(capacity)
            anchor._require_capacity_ready(capacity)
            has_receipts = capacity.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'pending_reconciliations'"
            ).fetchone()
            if has_receipts is not None:
                receipt = capacity.execute(
                    """SELECT promoted_count, reclaimed_count FROM pending_reconciliations
                       WHERE capacity_scope_key = ? AND before_ns = ? AND plan_digest = ?""",
                    (anchor._capacity_scope_key, sqlite_before_ns, expected_digest),
                ).fetchone()
            else:
                receipt = None
        if receipt is not None:
            return {
                "schema_version": "cops.capacity-pending/v1",
                "state": "reconciled",
                "plan_digest": expected_digest,
                "promoted_count": receipt[0],
                "reclaimed_count": receipt[1],
            }

        entries, current_digest = anchor._capacity_pending_plan(before_ns)
        if current_digest != expected_digest:
            raise RunCapacityPlanChanged("pending reservation plan changed")
        promoted = sum(entry["classification"] == "materialized" for entry in entries)
        reclaimed = sum(entry["classification"] == "headless" for entry in entries)
        expected_rows = {
            (entry["store"][0], entry["reservation"][0]): tuple(entry["reservation"][1:]) for entry in entries
        }
        with anchor._capacity_connection() as capacity:
            capacity.execute("BEGIN IMMEDIATE")
            try:
                anchor._capacity_schema(capacity)
                anchor._require_capacity_ready(capacity)
                locked = capacity.execute(
                    """SELECT requests.store_key, requests.request_id, requests.run_id,
                              requests.plan_sha256, requests.policy_sha256,
                              requests.snapshot_sha256, requests.created_at_ns,
                              stores.state_root_sha256, stores.state_root_path,
                              stores.state_dev, stores.state_ino, stores.checkout_key,
                              stores.checkout_dev, stores.checkout_ino,
                              stores.capacity_scope_key, stores.capacity_scope_dev,
                              stores.capacity_scope_ino
                       FROM requests JOIN stores USING (store_key)
                       WHERE requests.state = 'pending'
                         AND stores.capacity_scope_key = ?
                         AND requests.created_at_ns < ?
                       ORDER BY requests.store_key, requests.request_id LIMIT ?""",
                    (anchor._capacity_scope_key, sqlite_before_ns, _MAX_RESERVATIONS + 1),
                ).fetchall()
                locked_rows = {(row[0], row[1]): tuple(row[2:7]) for row in locked}
                if locked_rows != expected_rows:
                    raise RunCapacityPlanChanged("pending reservation plan changed")
                for locked_row, entry in zip(locked, entries, strict=True):
                    locked_store = (locked_row[0], *locked_row[7:])
                    locked_reservation = tuple(locked_row[1:7])
                    locked_classification = anchor._pending_local_observation(locked_store, locked_reservation)
                    if locked_classification != entry["classification"]:
                        raise RunCapacityPlanChanged("pending reservation plan changed")
                if reclaimed:
                    tombstone_count = capacity.execute(
                        """SELECT COUNT(*) FROM tombstones JOIN stores USING (store_key)
                           WHERE stores.capacity_scope_key = ?""",
                        (anchor._capacity_scope_key,),
                    ).fetchone()[0]
                    retiring_count = capacity.execute(
                        """SELECT COUNT(*) FROM requests JOIN stores USING (store_key)
                           WHERE stores.capacity_scope_key = ? AND requests.state = 'retiring'""",
                        (anchor._capacity_scope_key,),
                    ).fetchone()[0]
                    if tombstone_count + retiring_count + reclaimed > _MAX_TOMBSTONES:
                        raise RunCapacityExceeded("shared tombstone capacity exceeded")
                retired_at_ns = time.time_ns()
                for entry in entries:
                    store_key = entry["store"][0]
                    request_id, run_id, *_rest = entry["reservation"]
                    if entry["classification"] == "materialized":
                        capacity.execute(
                            "UPDATE requests SET state = 'active' "
                            "WHERE store_key = ? AND request_id = ? AND run_id = ?",
                            (store_key, request_id, run_id),
                        )
                    else:
                        capacity.execute(
                            "INSERT INTO tombstones VALUES (?, ?, ?, ?, ?)",
                            (store_key, request_id, run_id, retired_at_ns, expected_digest),
                        )
                        capacity.execute(
                            "DELETE FROM requests WHERE store_key = ? AND request_id = ? AND run_id = ?",
                            (store_key, request_id, run_id),
                        )
                capacity.execute(
                    "INSERT INTO pending_reconciliations VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        anchor._capacity_scope_key,
                        sqlite_before_ns,
                        expected_digest,
                        time.time_ns(),
                        promoted,
                        reclaimed,
                    ),
                )
                capacity.commit()
            except BaseException:
                capacity.rollback()
                raise
        return {
            "schema_version": "cops.capacity-pending/v1",
            "state": "reconciled",
            "plan_digest": expected_digest,
            "promoted_count": promoted,
            "reclaimed_count": reclaimed,
        }

    @classmethod
    def migrate_shared_capacity(
        cls,
        capacity_root: Path | str,
        default_state_roots: Sequence[Path | str],
        inventory: Sequence[Mapping[str, object]],
        inventory_digest: str,
        *,
        quiesced: bool,
        inventory_complete: bool,
        create_capacity_root: Callable[[Path], None] | None = None,
    ) -> dict[str, object]:
        """Import an attested legacy inventory and enable shared admission."""

        if len(default_state_roots) > 256 or len(inventory) > 256:
            raise RunCapacityExceeded("capacity inventory exceeds 256 stores")
        if quiesced is not True or inventory_complete is not True:
            raise ValueError("quiesced and inventory_complete attestations are required")
        expected_digest = _digest(inventory_digest, "inventory_digest")
        capacity_path = _absolute_path(capacity_root, "capacity_root")
        defaults = tuple(dict.fromkeys(_absolute_path(item, "default_state_root") for item in default_state_roots))

        # A durable manifest, rather than mutable post-upgrade database bytes,
        # is the retry authority.  Inspect it before canonicalizing the caller's
        # inventory: upgrading a v1-v3 local index necessarily changes its byte
        # digest, and a lost acknowledgement after the ready commit must remain
        # an exact, non-mutating success.
        saved_state: str | None = None
        saved_digest: str | None = None
        saved_version: int | None = None
        saved_entries: tuple[tuple[object, ...], ...] = ()
        try:
            os.lstat(capacity_path / _CAPACITY_NAME)
        except FileNotFoundError:
            pass
        except OSError as error:
            raise RunStoreError("shared capacity storage is unavailable") from error
        else:
            saved_anchor = object.__new__(cls)
            saved_anchor._capacity_root = None
            saved_anchor._capacity_root_identity = None
            try:
                saved_anchor._set_capacity_root(capacity_path)
                with saved_anchor._capacity_read_connection() as capacity:
                    saved_version = capacity.execute("PRAGMA user_version").fetchone()[0]
                    if saved_version == 0:
                        # Losing power before the first commit can leave an empty index.
                        # Only the attested write transaction can initialize it.
                        cls._check_empty_capacity_schema(capacity)
                    else:
                        saved_anchor._capacity_schema(capacity)
                        row = capacity.execute(
                            "SELECT state, inventory_digest FROM migration WHERE singleton = 1"
                        ).fetchone()
                        if row is None:
                            raise RunIntegrityError("invalid shared capacity migration state")
                        saved_state, saved_digest = row
                        saved_entries = tuple(
                            capacity.execute(
                                """SELECT store_key, inventory_digest, ordinal, manifest_json, state
                                   FROM migration_entries
                                   ORDER BY ordinal LIMIT ?""",
                                (_MAX_JSON_ITEMS + 1,),
                            ).fetchall()
                        )
                        if len(saved_entries) > _MAX_JSON_ITEMS:
                            raise RunIntegrityError("capacity migration manifest is too large")
                        if (
                            saved_version == 4
                            and saved_state == "migrating"
                            and (
                                saved_digest is not None
                                or saved_entries
                                or capacity.execute("SELECT 1 FROM imports LIMIT 1").fetchone()
                            )
                        ):
                            raise RunIntegrityError("unverifiable v4 capacity migration progress")
            except (OSError, SecureDirectoryError) as error:
                raise RunStoreError("shared capacity storage is unavailable") from error
            if saved_digest is not None:
                canonical = cls._validate_saved_capacity_manifest(saved_digest, saved_entries, inventory)
            elif saved_entries or saved_state == "ready":
                raise RunIntegrityError("invalid shared capacity migration state")
            if saved_digest is not None and saved_digest != expected_digest:
                raise RunConflict("shared capacity migration state changed")
            if saved_state == "ready" and saved_digest == expected_digest:
                with saved_anchor._capacity_read_connection() as capacity:
                    saved_anchor._capacity_schema(capacity)
                    if saved_version == 5:
                        cls._capacity_progress_rows(capacity, expected_digest, canonical)
                    if any(item["_entry_state"] != "imported" for item in canonical):
                        raise RunIntegrityError("invalid ready capacity migration manifest")
                    return {
                        "state": "ready",
                        "inventory_digest": expected_digest,
                        "stores": capacity.execute("SELECT COUNT(*) FROM migration_entries").fetchone()[0],
                        "requests": capacity.execute("SELECT COUNT(*) FROM requests").fetchone()[0],
                        "tombstones": capacity.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0],
                    }

        if saved_digest != expected_digest:
            preview = cls.capacity_migration_status(capacity_path, defaults, inventory)
            if preview["missing_inventory"]:
                raise RunConflict("capacity inventory is incomplete")
            if preview["inventory_digest"] != expected_digest:
                raise RunConflict("capacity inventory changed")
            # The public preview deliberately strips authenticated database
            # images and derived bounds.  Re-capture them for apply and bind
            # that second image to the exact preview/digest before creating
            # the shared pool or upgrading any local index.
            canonical = cls._canonical_capacity_inventory(capacity_path, inventory)
            cls._validate_capacity_inventory_bounds(canonical)
            public_inventory = cls._public_capacity_inventory(canonical)
            if public_inventory != tuple(preview["inventory"]):
                raise RunConflict("capacity inventory changed")
            encoded_inventory = json.dumps(public_inventory, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if hashlib.sha256(encoded_inventory).hexdigest() != expected_digest:
                raise RunConflict("capacity inventory changed")
            discovered = cls._reservation_files(defaults)
            supplied = {
                Path(str(item["state_root"])) / str(item["checkout_key"]) / _RESERVATIONS_NAME
                for item in public_inventory
            }
            if any(path not in supplied for path in discovered):
                raise RunConflict("capacity inventory is incomplete")

        # Preview is deliberately non-mutating.  Apply creates the private pool
        # root only after the exact digest and both operator attestations have
        # been validated.
        try:
            capacity_fd = open_directory_no_symlinks(capacity_path)
        except FileNotFoundError, SecureDirectoryError:
            try:
                os.lstat(capacity_path)
            except FileNotFoundError:
                try:
                    if create_capacity_root is not None:
                        create_capacity_root(capacity_path)
                    else:
                        parent_fd = open_directory_no_symlinks(capacity_path.parent)
                        try:
                            os.mkdir(capacity_path.name, mode=0o700, dir_fd=parent_fd)
                        finally:
                            os.close(parent_fd)
                    capacity_fd = open_directory_no_symlinks(capacity_path)
                except (OSError, SecureDirectoryError) as error:
                    raise RunStoreError("shared capacity storage is unavailable") from error
            except OSError as error:
                raise RunStoreError("shared capacity storage is unavailable") from error
            else:
                raise RunStoreError("shared capacity storage is unavailable")
        try:
            _private_dir(capacity_fd)
        finally:
            os.close(capacity_fd)

        stores: list[RunStore] = []
        for item in canonical:
            store = cls(
                Path(str(item["state_root"])),
                Path(str(item["checkout_root"])),
                str(item["snapshot_sha256"]),
                capacity_root=capacity_path,
                capacity_scope=Path(str(item["capacity_scope"])),
            )
            saved_store_key = item.get("_store_key")
            if saved_store_key is not None and saved_store_key != store._capacity_store_key:
                raise RunIntegrityError("capacity migration store binding changed")
            item["_store_key"] = store._capacity_store_key
            stores.append(store)

        # Empty inventory is an explicit, digest-bound operator attestation for
        # a fresh installation.  Construct a non-local anchor for the pool so
        # that apply does not need to invent a checkout/store binding.
        if stores:
            anchor = stores[0]
        else:
            anchor = object.__new__(cls)
            anchor._capacity_root = None
            anchor._capacity_root_identity = None
            anchor._set_capacity_root(capacity_path)
        initial_progress: list[tuple[object, ...]] = []
        if saved_digest != expected_digest:
            legacy_created_at_ns = time.time_ns()
            for ordinal, (store, item) in enumerate(zip(stores, canonical, strict=True)):
                initial_progress.append(
                    (
                        store._capacity_store_key,
                        expected_digest,
                        ordinal,
                        item["database_dev"],
                        item["database_ino"],
                        item["database_sha256"],
                        item["_database_version"],
                        legacy_created_at_ns,
                        cls._expected_v4_inventory_semantic(store, item, legacy_created_at_ns),
                        None,
                        None,
                        None,
                    )
                )
        else:
            # Authenticate every saved entry before opening any writable pool
            # or local connection.  A skipped imported entry is still evidence.
            observed_inventory: list[dict[str, object]] = []
            with anchor._capacity_read_connection() as capacity:
                anchor._capacity_schema(capacity)
                progress = cls._capacity_progress_rows(capacity, expected_digest, canonical)
                for store, item in zip(stores, canonical, strict=True):
                    key = store._capacity_store_key
                    row = progress[key]
                    current = cls._observe_migration_local(store, item, row)
                    if item["_entry_state"] == "imported":
                        if row[11] is None or current["_database_version"] != 4:
                            raise RunIntegrityError("invalid imported capacity progress")
                        cls._validate_imported_capacity_content(capacity, store, current, expected_digest)
                    elif (
                        capacity.execute("SELECT 1 FROM imports WHERE store_key = ?", (key,)).fetchone()
                        or capacity.execute("SELECT 1 FROM stores WHERE store_key = ?", (key,)).fetchone()
                        or capacity.execute("SELECT 1 FROM requests WHERE store_key = ?", (key,)).fetchone()
                        or capacity.execute("SELECT 1 FROM tombstones WHERE store_key = ?", (key,)).fetchone()
                    ):
                        raise RunIntegrityError("pending capacity progress has imported content")
                    del current["_database_image"]
                    observed_inventory.append(current)
                cls._validate_capacity_inventory_bounds(observed_inventory)
        # Persist the complete ordered manifest in one FULL-sync transaction
        # before upgrading any local database.  Subsequent exact-digest retries
        # use these immutable entries and never depend on a changed DB hash.
        manifest_committed = False
        with anchor._capacity_connection() as capacity:
            capacity.execute("PRAGMA synchronous = FULL")
            capacity.execute("BEGIN IMMEDIATE")
            try:
                anchor._capacity_schema(capacity)
                row = capacity.execute("SELECT state, inventory_digest FROM migration WHERE singleton = 1").fetchone()
                empty_digest = hashlib.sha256(b"[]").hexdigest()
                if row == ("ready", empty_digest):
                    occupied = sum(
                        (
                            capacity.execute("SELECT COUNT(*) FROM requests").fetchone()[0],
                            capacity.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0],
                            capacity.execute("SELECT COUNT(*) FROM imports").fetchone()[0],
                            capacity.execute("SELECT COUNT(*) FROM stores").fetchone()[0],
                        )
                    )
                    if occupied:
                        raise RunConflict("shared capacity migration state changed")
                    capacity.execute(
                        "UPDATE migration SET state = 'migrating', inventory_digest = ?, completed_at_ns = NULL",
                        (expected_digest,),
                    )
                elif row == ("migrating", None):
                    capacity.execute(
                        """UPDATE migration SET inventory_digest = ?, started_at_ns = ?
                           WHERE singleton = 1""",
                        (expected_digest, time.time_ns()),
                    )
                elif row != ("migrating", expected_digest):
                    raise RunConflict("shared capacity migration state changed")
                existing = capacity.execute(
                    """SELECT store_key, inventory_digest, ordinal, manifest_json, state
                       FROM migration_entries ORDER BY ordinal"""
                ).fetchall()
                if not existing:
                    for ordinal, (store, item) in enumerate(zip(stores, canonical, strict=True)):
                        manifest = {key: value for key, value in item.items() if not key.startswith("_")}
                        capacity.execute(
                            "INSERT INTO migration_entries VALUES (?, ?, ?, ?, 'pending')",
                            (
                                store._capacity_store_key,
                                expected_digest,
                                ordinal,
                                json.dumps(manifest, sort_keys=True, separators=(",", ":")),
                            ),
                        )
                        capacity.execute(
                            "INSERT INTO migration_progress VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            initial_progress[ordinal],
                        )
                    manifest_committed = True
                else:
                    expected_entries = [
                        (
                            store._capacity_store_key,
                            expected_digest,
                            ordinal,
                            json.dumps(
                                {key: value for key, value in item.items() if not key.startswith("_")},
                                sort_keys=True,
                                separators=(",", ":"),
                            ),
                            str(item.get("_entry_state", "pending")),
                        )
                        for ordinal, (store, item) in enumerate(zip(stores, canonical, strict=True))
                    ]
                    if existing != expected_entries:
                        raise RunIntegrityError("invalid capacity migration manifest")
                capacity.commit()
            except BaseException:
                capacity.rollback()
                raise
        if manifest_committed:
            cls._capacity_migration_checkpoint("manifest", None)

        # Recheck after the durable manifest boundary as well: the process may
        # have been interrupted there, or a local image may have changed since
        # the first capture.  Do this for all entries before upgrading any one.
        with anchor._capacity_read_connection() as capacity:
            anchor._capacity_schema(capacity)
            progress = cls._capacity_progress_rows(capacity, expected_digest, canonical)
            observed: dict[str, dict[str, object]] = {}
            for store, item in zip(stores, canonical, strict=True):
                key = store._capacity_store_key
                row = progress[key]
                current = cls._observe_migration_local(store, item, row)
                observed[key] = current
                if item.get("_entry_state") == "imported":
                    if row[11] is None or current["_database_version"] != 4:
                        raise RunIntegrityError("invalid imported capacity progress")
                    cls._validate_imported_capacity_content(capacity, store, current, expected_digest)
                elif (
                    capacity.execute("SELECT 1 FROM imports WHERE store_key = ?", (key,)).fetchone()
                    or capacity.execute("SELECT 1 FROM stores WHERE store_key = ?", (key,)).fetchone()
                    or capacity.execute("SELECT 1 FROM requests WHERE store_key = ?", (key,)).fetchone()
                    or capacity.execute("SELECT 1 FROM tombstones WHERE store_key = ?", (key,)).fetchone()
                ):
                    raise RunIntegrityError("pending capacity progress has imported content")

        # Upgrade and import one store at a time.  Local writes complete before
        # the pool transaction begins, so no local and pool write locks overlap.
        for store, item in zip(stores, canonical, strict=True):
            if item.get("_entry_state") == "imported":
                continue
            key = store._capacity_store_key
            row = progress[key]
            current = observed[key]
            version = current["_database_version"]
            if version in (1, 2, 3):
                with store._reservation_connection() as local:
                    store._reservation_schema(local, allow_migration=True, legacy_created_at_ns=int(row[7]))
                cls._capacity_migration_checkpoint("local_upgrade", store._capacity_store_key)
            elif version != 4:
                raise RunIntegrityError("reservation schema migration required")
            current = cls._observe_migration_local(store, item, row)
            if current["_database_version"] != 4:
                raise RunIntegrityError("capacity migration database upgrade failed")

            with anchor._capacity_connection() as capacity:
                capacity.execute("BEGIN IMMEDIATE")
                try:
                    anchor._capacity_schema(capacity)
                    if capacity.execute(
                        "SELECT state, inventory_digest FROM migration WHERE singleton = 1"
                    ).fetchone() != ("migrating", expected_digest):
                        raise RunConflict("shared capacity migration state changed")
                    entry = capacity.execute(
                        "SELECT state FROM migration_entries WHERE store_key = ?",
                        (store._capacity_store_key,),
                    ).fetchone()
                    if entry != ("pending",):
                        raise RunConflict("shared capacity migration state changed")
                    capacity.execute(
                        """UPDATE migration_progress
                           SET upgraded_dev = ?, upgraded_ino = ?, upgraded_sha256 = ?
                           WHERE store_key = ?""",
                        (
                            current["database_dev"],
                            current["database_ino"],
                            current["database_sha256"],
                            key,
                        ),
                    )
                    with store._reservation_connection(read_only=True) as local:
                        store._reservation_schema(local, allow_migration=False)
                        store._sync_capacity(capacity, local)
                        request_count = local.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
                        tombstone_count = local.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0]
                    capacity.execute(
                        """INSERT INTO imports
                           (store_key, inventory_digest, imported_at_ns, request_count, tombstone_count)
                           VALUES (?, ?, ?, ?, ?)
                           ON CONFLICT(store_key) DO UPDATE SET
                               inventory_digest=excluded.inventory_digest,
                               imported_at_ns=excluded.imported_at_ns,
                               request_count=excluded.request_count,
                               tombstone_count=excluded.tombstone_count""",
                        (
                            store._capacity_store_key,
                            expected_digest,
                            time.time_ns(),
                            request_count,
                            tombstone_count,
                        ),
                    )
                    capacity.execute(
                        "UPDATE migration_entries SET state = 'imported' WHERE store_key = ?",
                        (store._capacity_store_key,),
                    )
                    cls._validate_imported_capacity_content(capacity, store, current, expected_digest)
                    capacity.commit()
                except BaseException:
                    capacity.rollback()
                    raise
            cls._capacity_migration_checkpoint("import", store._capacity_store_key)

        discovered = set(cls._reservation_files(defaults))
        supplied = {
            Path(str(item["state_root"])) / str(item["checkout_key"]) / _RESERVATIONS_NAME for item in canonical
        }
        if not discovered.issubset(supplied):
            raise RunConflict("capacity inventory changed")
        with anchor._capacity_connection() as capacity:
            capacity.execute("BEGIN IMMEDIATE")
            try:
                anchor._capacity_schema(capacity)
                if capacity.execute("SELECT state, inventory_digest FROM migration WHERE singleton = 1").fetchone() != (
                    "migrating",
                    expected_digest,
                ):
                    raise RunConflict("shared capacity migration state changed")
                # The earliest imported entry may have changed while later
                # entries were upgraded.  Check all imported images and pool
                # rows under the final pool transaction before marking ready.
                progress = cls._capacity_progress_rows(capacity, expected_digest, canonical)
                for store, item in zip(stores, canonical, strict=True):
                    key = store._capacity_store_key
                    if capacity.execute(
                        "SELECT state FROM migration_entries WHERE store_key = ?", (key,)
                    ).fetchone() != ("imported",):
                        raise RunIntegrityError("invalid capacity migration progress")
                    row = progress[key]
                    current = cls._observe_migration_local(store, item, row)
                    if row[11] is None or current["_database_version"] != 4:
                        raise RunIntegrityError("invalid imported capacity progress")
                    cls._validate_imported_capacity_content(capacity, store, current, expected_digest)
                pending = capacity.execute(
                    "SELECT COUNT(*) FROM migration_entries WHERE state != 'imported'"
                ).fetchone()[0]
                if pending:
                    raise RunConflict("shared capacity migration state changed")
                request_overflow = capacity.execute(
                    """SELECT 1 FROM requests JOIN stores USING (store_key)
                       GROUP BY stores.capacity_scope_key HAVING COUNT(*) > ? LIMIT 1""",
                    (_MAX_RESERVATIONS,),
                ).fetchone()
                tombstone_overflow = capacity.execute(
                    """WITH occupied_slots AS (
                           SELECT store_key FROM tombstones
                           UNION ALL
                           SELECT store_key FROM requests WHERE state = 'retiring'
                       )
                       SELECT 1 FROM occupied_slots JOIN stores USING (store_key)
                       GROUP BY stores.capacity_scope_key HAVING COUNT(*) > ? LIMIT 1""",
                    (_MAX_TOMBSTONES,),
                ).fetchone()
                if request_overflow or tombstone_overflow:
                    raise RunCapacityExceeded("shared capacity bound exceeded")
                capacity.execute(
                    """UPDATE migration SET state = 'ready', inventory_digest = ?, completed_at_ns = ?
                       WHERE singleton = 1 AND state = 'migrating'""",
                    (expected_digest, time.time_ns()),
                )
                capacity.commit()
            except BaseException:
                capacity.rollback()
                raise
        cls._capacity_migration_checkpoint("ready", None)
        with anchor._capacity_read_connection() as capacity:
            anchor._capacity_schema(capacity)
            imported_requests = capacity.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
            imported_tombstones = capacity.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0]
        return {
            "state": "ready",
            "inventory_digest": expected_digest,
            "stores": len(stores),
            "requests": imported_requests,
            "tombstones": imported_tombstones,
        }

    def _capacity_store_binding(self) -> tuple[str, ...]:
        return (
            hashlib.sha256(os.fsencode(self.state_root)).hexdigest(),
            os.fspath(self.state_root),
            str(self._root_identity[0]),
            str(self._root_identity[1]),
            self.checkout_key,
            str(self._checkout_identity[0]),
            str(self._checkout_identity[1]),
            self._capacity_scope_key,
            str(self._capacity_scope_identity[0]),
            str(self._capacity_scope_identity[1]),
        )

    def _capacity_store_row(self, db: sqlite3.Connection) -> tuple[str, ...] | None:
        return db.execute(
            """SELECT state_root_sha256, state_root_path, state_dev, state_ino,
                      checkout_key, checkout_dev, checkout_ino,
                      capacity_scope_key, capacity_scope_dev, capacity_scope_ino
               FROM stores WHERE store_key = ?""",
            (self._capacity_store_key,),
        ).fetchone()

    def _require_bound_capacity_store(self, db: sqlite3.Connection) -> None:
        if self._capacity_store_row(db) != self._capacity_store_binding():
            raise RunConflict("shared capacity store is not registered for retirement")

    def _bind_capacity_store(self, db: sqlite3.Connection) -> None:
        saved = self._capacity_store_binding()
        row = self._capacity_store_row(db)
        if row is None:
            db.execute(
                """INSERT INTO stores
                   (store_key, state_root_sha256, state_root_path, state_dev, state_ino,
                    checkout_key, checkout_dev, checkout_ino,
                    capacity_scope_key, capacity_scope_dev, capacity_scope_ino)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (self._capacity_store_key, *saved),
            )
        elif row != saved:
            raise RunIntegrityError("shared capacity store binding changed")

    def _sync_capacity(self, capacity: sqlite3.Connection, local: sqlite3.Connection) -> None:
        """Import legacy local rows while the global admission lock is held."""

        self._bind_capacity_store(capacity)
        local_requests = local.execute(
            """SELECT request_id, run_id, plan_sha256, policy_sha256, snapshot_sha256,
                      created_at_ns, retention_state, retention_digest
               FROM requests ORDER BY request_id LIMIT ?""",
            (_MAX_JSON_ITEMS + 1,),
        ).fetchall()
        if len(local_requests) > _MAX_JSON_ITEMS:
            raise RunIntegrityError("reservation index is too large")
        for row in local_requests:
            _validate_capacity_request(row)
            request, run_id, plan, policy, snapshot, created, retention_state, retention_digest = row
            tombstone = capacity.execute(
                "SELECT run_id FROM tombstones WHERE store_key = ? AND request_id = ?",
                (self._capacity_store_key, request),
            ).fetchone()
            if tombstone is not None:
                raise RunIntegrityError("active reservation conflicts with shared tombstone")
            saved = capacity.execute(
                """SELECT run_id, plan_sha256, policy_sha256, snapshot_sha256, created_at_ns,
                          state, retirement_digest
                   FROM requests WHERE store_key = ? AND request_id = ?""",
                (self._capacity_store_key, request),
            ).fetchone()
            state = "retiring" if retention_state == "deleting" else "active"
            expected = (run_id, plan, policy, snapshot, created, state, retention_digest)
            if saved is None:
                capacity.execute(
                    """INSERT INTO requests
                       (store_key, request_id, run_id, plan_sha256, policy_sha256,
                        snapshot_sha256, created_at_ns, state, retirement_digest)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (self._capacity_store_key, request, *expected),
                )
            elif saved != expected:
                raise RunIntegrityError("shared reservation binding changed")
        local_tombstones = local.execute(
            """SELECT request_id, run_id, retired_at_ns, retirement_digest
               FROM tombstones ORDER BY request_id LIMIT ?""",
            (_MAX_JSON_ITEMS + 1,),
        ).fetchall()
        if len(local_tombstones) > _MAX_JSON_ITEMS:
            raise RunIntegrityError("reservation tombstone index is too large")
        for row in local_tombstones:
            _validate_capacity_tombstone(row)
            request, run_id, retired, retirement = row
            saved = capacity.execute(
                """SELECT run_id, retired_at_ns, retirement_digest FROM tombstones
                   WHERE store_key = ? AND request_id = ?""",
                (self._capacity_store_key, request),
            ).fetchone()
            expected = (run_id, retired, retirement)
            if saved is None:
                capacity.execute(
                    "INSERT INTO tombstones VALUES (?, ?, ?, ?, ?)",
                    (self._capacity_store_key, request, *expected),
                )
            elif saved != expected:
                raise RunIntegrityError("shared tombstone binding changed")
            capacity.execute(
                "DELETE FROM requests WHERE store_key = ? AND request_id = ? AND run_id = ?",
                (self._capacity_store_key, request, run_id),
            )

    def _capacity_checkpoint(self, checkpoint: str, run_id: str) -> None:
        """Test hook for simulating loss at durable shared-capacity boundaries."""

        del checkpoint, run_id

    @classmethod
    def _capacity_migration_checkpoint(cls, checkpoint: str, store_key: str | None) -> None:
        """Test hook for simulating loss after durable migration boundaries."""

        del cls, checkpoint, store_key

    def _validate_saved_reservation(
        self,
        run_id: object,
        saved_plan: object,
        saved_policy: object,
        saved_snapshot: object,
        retention_state: object,
        plan: str,
        policy: str,
    ) -> None:
        if (
            not isinstance(run_id, str)
            or _RUN_ID.fullmatch(run_id) is None
            or not isinstance(saved_plan, str)
            or _DIGEST.fullmatch(saved_plan) is None
            or not isinstance(saved_policy, str)
            or _DIGEST.fullmatch(saved_policy) is None
            or not isinstance(saved_snapshot, str)
            or _DIGEST.fullmatch(saved_snapshot) is None
        ):
            raise RunIntegrityError("invalid saved reservation")
        _validate_reservation_replay(
            saved_plan=saved_plan,
            saved_policy=saved_policy,
            saved_snapshot=saved_snapshot,
            retention_state=retention_state,
            plan=plan,
            policy=policy,
            snapshot=self.snapshot_sha256,
        )

    def _reserve_local(
        self,
        db: sqlite3.Connection,
        request: str,
        plan: str,
        policy_digest: str,
    ) -> str:
        db.execute("BEGIN IMMEDIATE")
        try:
            row = db.execute(
                """SELECT run_id, plan_sha256, policy_sha256, snapshot_sha256, retention_state
                   FROM requests WHERE request_id = ?""",
                (request,),
            ).fetchone()
            if db.execute("SELECT 1 FROM tombstones WHERE request_id = ?", (request,)).fetchone() is not None:
                raise RunIdempotencyExpired("request_id belongs to a retired run")
            if row is None:
                occupied = db.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
                if occupied >= _MAX_RESERVATIONS:
                    raise RunCapacityExceeded("reservation capacity exhausted")
                run_id = secrets.token_hex(16)
                db.execute(
                    """INSERT INTO requests
                       (request_id, run_id, plan_sha256, policy_sha256, snapshot_sha256, created_at_ns)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (request, run_id, plan, policy_digest, self.snapshot_sha256, time.time_ns()),
                )
            else:
                run_id, saved_plan, saved_policy, saved_snapshot, retention_state = row
                self._validate_saved_reservation(
                    run_id,
                    saved_plan,
                    saved_policy,
                    saved_snapshot,
                    retention_state,
                    plan,
                    policy_digest,
                )
            db.commit()
            return run_id
        except BaseException:
            db.rollback()
            raise

    def _reserve_shared(
        self,
        db: sqlite3.Connection,
        request: str,
        plan: str,
        policy_digest: str,
    ) -> str:
        # Read local evidence before taking the pool lock.  Shared writers must
        # never hold both SQLite write locks: the durable pool intent is
        # committed first, the local reservation second, and the pool intent is
        # promoted last.  A crash therefore over-counts conservatively and an
        # exact-key retry can finish the same run identifier.
        if db.execute("SELECT 1 FROM tombstones WHERE request_id = ?", (request,)).fetchone() is not None:
            raise RunIdempotencyExpired("request_id belongs to a retired run")
        local_before = db.execute(
            """SELECT run_id, plan_sha256, policy_sha256, snapshot_sha256,
                      created_at_ns, retention_state
               FROM requests WHERE request_id = ?""",
            (request,),
        ).fetchone()

        with self._capacity_connection() as capacity:
            capacity.execute("BEGIN IMMEDIATE")
            try:
                self._capacity_schema(capacity)
                self._require_capacity_ready(capacity)
                self._bind_capacity_store(capacity)
                if (
                    capacity.execute(
                        "SELECT 1 FROM tombstones WHERE store_key = ? AND request_id = ?",
                        (self._capacity_store_key, request),
                    ).fetchone()
                    is not None
                ):
                    raise RunIdempotencyExpired("request_id belongs to a retired run")
                shared = capacity.execute(
                    """SELECT run_id, plan_sha256, policy_sha256, snapshot_sha256,
                              created_at_ns, state
                       FROM requests WHERE store_key = ? AND request_id = ?""",
                    (self._capacity_store_key, request),
                ).fetchone()
                if shared is None:
                    if local_before is not None:
                        raise RunIntegrityError("local reservation is missing from shared capacity")
                    occupied = capacity.execute(
                        """SELECT COUNT(*) FROM requests AS requests
                           JOIN stores AS stores ON stores.store_key = requests.store_key
                           WHERE stores.capacity_scope_key = ?""",
                        (self._capacity_scope_key,),
                    ).fetchone()[0]
                    if occupied >= _MAX_RESERVATIONS:
                        raise RunCapacityExceeded("reservation capacity exhausted")
                    run_id = secrets.token_hex(16)
                    created_at_ns = time.time_ns()
                    capacity.execute(
                        """INSERT INTO requests
                           (store_key, request_id, run_id, plan_sha256, policy_sha256,
                            snapshot_sha256, created_at_ns, state)
                           VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')""",
                        (
                            self._capacity_store_key,
                            request,
                            run_id,
                            plan,
                            policy_digest,
                            self.snapshot_sha256,
                            created_at_ns,
                        ),
                    )
                    shared_state = "pending"
                else:
                    run_id, saved_plan, saved_policy, saved_snapshot, created_at_ns, shared_state = shared
                    if shared_state not in ("pending", "active"):
                        raise RunIntegrityError("invalid shared reservation state")
                    self._validate_saved_reservation(
                        run_id,
                        saved_plan,
                        saved_policy,
                        saved_snapshot,
                        "active",
                        plan,
                        policy_digest,
                    )
                capacity.commit()
            except BaseException:
                if capacity.in_transaction:
                    capacity.rollback()
                raise

        self._capacity_checkpoint("reserved", run_id)
        db.execute("BEGIN IMMEDIATE")
        try:
            if db.execute("SELECT 1 FROM tombstones WHERE request_id = ?", (request,)).fetchone() is not None:
                raise RunIdempotencyExpired("request_id belongs to a retired run")
            local = db.execute(
                """SELECT run_id, plan_sha256, policy_sha256, snapshot_sha256,
                          created_at_ns, retention_state
                   FROM requests WHERE request_id = ?""",
                (request,),
            ).fetchone()
            expected = (run_id, plan, policy_digest, self.snapshot_sha256, created_at_ns, "active")
            if local is None:
                if shared_state == "active":
                    raise RunIntegrityError("active shared reservation is missing locally")
                db.execute(
                    """INSERT INTO requests
                       (request_id, run_id, plan_sha256, policy_sha256, snapshot_sha256, created_at_ns)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (request, run_id, plan, policy_digest, self.snapshot_sha256, created_at_ns),
                )
            elif local != expected:
                raise RunIntegrityError("shared reservation differs from local reservation")
            db.commit()
        except BaseException:
            db.rollback()
            raise

        self._capacity_checkpoint("local", run_id)
        with self._capacity_connection() as capacity:
            capacity.execute("BEGIN IMMEDIATE")
            try:
                self._capacity_schema(capacity)
                self._require_capacity_ready(capacity)
                self._bind_capacity_store(capacity)
                shared = capacity.execute(
                    """SELECT run_id, plan_sha256, policy_sha256, snapshot_sha256,
                              created_at_ns, state
                       FROM requests WHERE store_key = ? AND request_id = ?""",
                    (self._capacity_store_key, request),
                ).fetchone()
                expected_shared = (
                    run_id,
                    plan,
                    policy_digest,
                    self.snapshot_sha256,
                    created_at_ns,
                    "pending",
                )
                if shared not in (expected_shared, (*expected_shared[:-1], "active")):
                    raise RunIntegrityError("shared reservation changed during materialization")
                capacity.execute(
                    """UPDATE requests SET state = 'active'
                       WHERE store_key = ? AND request_id = ? AND run_id = ?""",
                    (self._capacity_store_key, request, run_id),
                )
                capacity.commit()
            except BaseException:
                capacity.rollback()
                raise
        self._capacity_checkpoint("active", run_id)
        return run_id

    def _reserve_request(
        self,
        db: sqlite3.Connection,
        request: str,
        plan: str,
        policy_digest: str,
    ) -> str:
        if self._capacity_root is None:
            return self._reserve_local(db, request, plan, policy_digest)
        return self._reserve_shared(db, request, plan, policy_digest)

    def _claim_shared_retirement(
        self,
        digest: str,
        expected: dict[str, tuple[str, int, int | None]],
        bindings: dict[str, tuple[str, str, str, str, int]],
        reviewed_bindings: dict[str, tuple[str, str, str, str, int]],
        retired: dict[str, tuple[str, str]],
        retired_rows: dict[str, tuple[str, int, str]],
        recovering: bool,
    ) -> None:
        """Durably reserve every shared tombstone slot before local cleanup."""

        if self._capacity_root is None:
            return
        with self._capacity_connection() as capacity:
            capacity.execute("BEGIN IMMEDIATE")
            try:
                self._capacity_schema(capacity)
                self._require_capacity_ready(capacity)
                self._require_bound_capacity_store(capacity)
                new_intents: list[tuple[str, str]] = []
                for request, (run_id, _created, _version) in expected.items():
                    tombstone = capacity.execute(
                        """SELECT run_id, retired_at_ns, retirement_digest FROM tombstones
                           WHERE store_key = ? AND request_id = ?""",
                        (self._capacity_store_key, request),
                    ).fetchone()
                    shared = capacity.execute(
                        """SELECT run_id, plan_sha256, policy_sha256, snapshot_sha256,
                                  created_at_ns, state, retirement_digest FROM requests
                           WHERE store_key = ? AND request_id = ?""",
                        (self._capacity_store_key, request),
                    ).fetchone()
                    if retired.get(request) == (run_id, digest):
                        if tombstone == retired_rows.get(request) and shared is None:
                            continue
                        if shared is None or shared[-2:] != ("retiring", digest):
                            raise RunConflict("shared retirement plan changed")
                    else:
                        if tombstone is not None or shared is None:
                            raise RunConflict("shared retirement plan changed")
                    binding = bindings.get(request)
                    reviewed_binding = reviewed_bindings.get(request)
                    if binding is not None and reviewed_binding is not None and binding != reviewed_binding:
                        raise RunIntegrityError("reviewed retirement binding changed")
                    binding = binding or reviewed_binding
                    if binding is None:
                        raise RunIntegrityError("shared retirement binding unavailable")
                    if shared[:5] != binding:
                        raise RunIntegrityError("shared retirement binding changed")
                    if shared[0] != run_id:
                        raise RunIntegrityError("shared retirement run changed")
                    if shared[-2:] == ("active", None):
                        if recovering or retired.get(request) is not None:
                            raise RunConflict("shared retirement plan changed")
                        new_intents.append((request, run_id))
                    elif shared[-2:] != ("retiring", digest):
                        raise RunConflict("shared retirement digest changed")
                tombstones = capacity.execute(
                    """SELECT COUNT(*) FROM tombstones JOIN stores USING (store_key)
                       WHERE stores.capacity_scope_key = ?""",
                    (self._capacity_scope_key,),
                ).fetchone()[0]
                retiring = capacity.execute(
                    """SELECT COUNT(*) FROM requests JOIN stores USING (store_key)
                       WHERE stores.capacity_scope_key = ? AND requests.state = 'retiring'""",
                    (self._capacity_scope_key,),
                ).fetchone()[0]
                if tombstones + retiring + len(new_intents) > _MAX_TOMBSTONES:
                    raise RunCapacityExceeded("shared tombstone capacity exhausted")
                for request, run_id in new_intents:
                    capacity.execute(
                        """UPDATE requests SET state = 'retiring', retirement_digest = ?
                           WHERE store_key = ? AND request_id = ? AND run_id = ?""",
                        (digest, self._capacity_store_key, request, run_id),
                    )
                capacity.commit()
            except BaseException:
                capacity.rollback()
                raise

    def _publish_local_retirement(self, request: str, run_id: str, digest: str) -> None:
        """Publish exactly one preauthorized local tombstone, without importing rows."""

        if self._capacity_root is None:
            return
        with self._reservation_connection(read_only=True) as local:
            self._reservation_schema(local, allow_migration=False)
            local_tombstone = local.execute(
                """SELECT run_id, retired_at_ns, retirement_digest FROM tombstones
                   WHERE request_id = ?""",
                (request,),
            ).fetchone()
        if local_tombstone is None or local_tombstone[0] != run_id or local_tombstone[2] != digest:
            raise RunConflict("local retirement tombstone changed")
        if type(local_tombstone[1]) is not int or local_tombstone[1] < 0:
            raise RunIntegrityError("invalid local retirement timestamp")
        with self._capacity_connection() as capacity:
            capacity.execute("BEGIN IMMEDIATE")
            try:
                self._capacity_schema(capacity)
                self._require_capacity_ready(capacity)
                self._require_bound_capacity_store(capacity)
                shared_tombstone = capacity.execute(
                    """SELECT run_id, retired_at_ns, retirement_digest FROM tombstones
                       WHERE store_key = ? AND request_id = ?""",
                    (self._capacity_store_key, request),
                ).fetchone()
                shared = capacity.execute(
                    """SELECT run_id, state, retirement_digest FROM requests
                       WHERE store_key = ? AND request_id = ?""",
                    (self._capacity_store_key, request),
                ).fetchone()
                if shared_tombstone is not None:
                    if shared_tombstone != local_tombstone or shared is not None:
                        raise RunIntegrityError("shared retirement tombstone changed")
                else:
                    if shared != (run_id, "retiring", digest):
                        raise RunConflict("shared retirement intent changed")
                    capacity.execute(
                        "INSERT INTO tombstones VALUES (?, ?, ?, ?, ?)",
                        (self._capacity_store_key, request, *local_tombstone),
                    )
                    capacity.execute(
                        "DELETE FROM requests WHERE store_key = ? AND request_id = ? AND run_id = ?",
                        (self._capacity_store_key, request, run_id),
                    )
                capacity.commit()
            except BaseException:
                capacity.rollback()
                raise

    def _reservation_schema(
        self,
        db: sqlite3.Connection,
        *,
        allow_migration: bool = True,
        allow_fresh: bool = False,
        allow_unbound_v3: bool = False,
        legacy_created_at_ns: int | None = None,
    ) -> None:
        """Bind the index to this checkout and each reservation to its snapshot."""

        db.execute("BEGIN IMMEDIATE" if allow_migration or allow_fresh else "BEGIN")
        try:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if not allow_migration and (
                version in (1, 2) or (version == 3 and (not allow_unbound_v3 or self._capacity_root is not None))
            ):
                raise RunIntegrityError("reservation schema migration required")
            if not allow_migration and version == 0 and not allow_fresh:
                raise RunIntegrityError("reservation schema initialization required")
            initialize_shared = self._capacity_root is not None and (allow_migration or (version == 0 and allow_fresh))
            if version == 0:
                if db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone() is not None:
                    raise RunIntegrityError("incomplete reservation schema")
                db.execute("""CREATE TABLE binding (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    checkout_key TEXT NOT NULL, checkout_dev TEXT NOT NULL,
                    checkout_ino TEXT NOT NULL, snapshot_sha256 TEXT NOT NULL
                )""")
                db.execute("""CREATE TABLE requests (
                    request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE,
                    plan_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL, created_at_ns INTEGER NOT NULL,
                    retention_state TEXT NOT NULL DEFAULT 'active'
                        CHECK (retention_state IN ('active', 'deleting')),
                    retention_digest TEXT
                )""")
                db.execute("""CREATE TABLE tombstones (
                    request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE,
                    retired_at_ns INTEGER NOT NULL, retirement_digest TEXT NOT NULL
                )""")
                db.execute(
                    "INSERT INTO binding VALUES (1, ?, ?, ?, ?)",
                    (
                        self.checkout_key,
                        str(self._checkout_identity[0]),
                        str(self._checkout_identity[1]),
                        self.snapshot_sha256,
                    ),
                )
                db.execute("PRAGMA user_version = 3")
            elif version == 1:
                # The first index schema bound the entire checkout to one
                # snapshot. Migrate its reservations without weakening their
                # original snapshot binding or blocking new runs after upgrade.
                old_snapshot = db.execute("SELECT snapshot_sha256 FROM binding WHERE singleton = 1").fetchone()
                if (
                    old_snapshot is None
                    or not isinstance(old_snapshot[0], str)
                    or _DIGEST.fullmatch(old_snapshot[0]) is None
                ):
                    raise RunIntegrityError("invalid reservation snapshot binding")
                db.execute("""CREATE TABLE requests_v2 (
                    request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE,
                    plan_sha256 TEXT NOT NULL, policy_sha256 TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL
                )""")
                db.execute(
                    "INSERT INTO requests_v2 SELECT request_id, run_id, plan_sha256, policy_sha256, ? FROM requests",
                    (old_snapshot[0],),
                )
                db.execute("DROP TABLE requests")
                db.execute("ALTER TABLE requests_v2 RENAME TO requests")
                db.execute("PRAGMA user_version = 2")
                version = 2
            if version == 2:
                db.execute("ALTER TABLE requests ADD COLUMN created_at_ns INTEGER NOT NULL DEFAULT 0")
                # A v2 reservation has no trustworthy creation timestamp. Date
                # it at migration so a later cutoff cannot silently treat every
                # legacy reservation as ancient and immediately eligible.
                migrated_at_ns = time.time_ns() if legacy_created_at_ns is None else legacy_created_at_ns
                if (
                    not isinstance(migrated_at_ns, int)
                    or isinstance(migrated_at_ns, bool)
                    or not 0 <= migrated_at_ns <= (1 << 63) - 1
                ):
                    raise RunIntegrityError("invalid legacy reservation migration timestamp")
                db.execute("UPDATE requests SET created_at_ns = ?", (migrated_at_ns,))
                db.execute("""ALTER TABLE requests ADD COLUMN retention_state TEXT NOT NULL DEFAULT 'active'
                    CHECK (retention_state IN ('active', 'deleting'))""")
                db.execute("ALTER TABLE requests ADD COLUMN retention_digest TEXT")
                db.execute("""CREATE TABLE tombstones (
                    request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE,
                    retired_at_ns INTEGER NOT NULL, retirement_digest TEXT NOT NULL
                )""")
                db.execute("PRAGMA user_version = 3")
            elif version not in (0, 1, 3, 4):
                raise RunIntegrityError("incompatible reservation schema")
            # Fresh and legacy migrations above may have advanced the schema.
            # Reload it before deciding whether shared-mode binding requires
            # the downgrade-resistant v4 marker.
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if db.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
                raise RunIntegrityError("reservation integrity check failed")
            rows = db.execute(
                "SELECT checkout_key, checkout_dev, checkout_ino, snapshot_sha256 FROM binding LIMIT 2"
            ).fetchall()
            if (
                len(rows) != 1
                or rows[0][:3] != (self.checkout_key, str(self._checkout_identity[0]), str(self._checkout_identity[1]))
                or not isinstance(rows[0][3], str)
                or _DIGEST.fullmatch(rows[0][3]) is None
            ):
                raise RunIntegrityError("reservation checkout binding changed")
            capacity_table = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'capacity_binding'"
            ).fetchone()
            if capacity_table is None and initialize_shared:
                db.execute("""CREATE TABLE capacity_binding (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    root_path TEXT NOT NULL, root_dev TEXT NOT NULL, root_ino TEXT NOT NULL,
                    scope_path TEXT NOT NULL, scope_dev TEXT NOT NULL, scope_ino TEXT NOT NULL,
                    store_key TEXT NOT NULL
                )""")
                capacity_table = (1,)
            if version == 4 and capacity_table is None:
                raise RunIntegrityError("shared capacity binding is missing")
            if capacity_table is not None:
                saved_capacity = db.execute(
                    """SELECT root_path, root_dev, root_ino, scope_path, scope_dev, scope_ino, store_key
                       FROM capacity_binding LIMIT 2"""
                ).fetchall()
                if not saved_capacity and initialize_shared:
                    db.execute(
                        "INSERT INTO capacity_binding VALUES (1, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            os.fspath(self._capacity_root),
                            str(self._capacity_root_identity[0]),
                            str(self._capacity_root_identity[1]),
                            os.fspath(self._capacity_scope),
                            str(self._capacity_scope_identity[0]),
                            str(self._capacity_scope_identity[1]),
                            self._capacity_store_key,
                        ),
                    )
                    saved_capacity = [
                        (
                            os.fspath(self._capacity_root),
                            str(self._capacity_root_identity[0]),
                            str(self._capacity_root_identity[1]),
                            os.fspath(self._capacity_scope),
                            str(self._capacity_scope_identity[0]),
                            str(self._capacity_scope_identity[1]),
                            self._capacity_store_key,
                        )
                    ]
                if len(saved_capacity) != 1:
                    raise RunIntegrityError("invalid shared capacity binding")
                root_path, root_dev, root_ino, scope_path, scope_dev, scope_ino, store_key = saved_capacity[0]
                try:
                    root = _absolute_path(root_path, "capacity_root")
                    scope = _absolute_path(scope_path, "capacity_scope")
                    if self._capacity_root is None:
                        self._set_capacity_root(root)
                    if self._capacity_scope is None:
                        self._set_capacity_scope(scope)
                except (TypeError, ValueError, OSError, SecureDirectoryError, RunStoreError) as error:
                    raise RunIntegrityError("invalid shared capacity binding") from error
                if (
                    root != self._capacity_root
                    or (root_dev, root_ino)
                    != (str(self._capacity_root_identity[0]), str(self._capacity_root_identity[1]))
                    or scope != self._capacity_scope
                    or (scope_dev, scope_ino)
                    != (str(self._capacity_scope_identity[0]), str(self._capacity_scope_identity[1]))
                    or store_key != self._capacity_store_key
                ):
                    raise RunIntegrityError("shared capacity binding changed")
                if version == 3:
                    if not initialize_shared:
                        raise RunIntegrityError("reservation schema migration required")
                    db.execute("PRAGMA user_version = 4")
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def create_run_idempotent(
        self,
        request_id: str,
        plan_sha256: str,
        policy_bytes: bytes,
        handoff: dict[str, str],
        evidence_for_run: Callable[[str], bytes],
        *,
        initial_payloads: dict[str, bytes] | None = None,
    ) -> dict[str, Any]:
        """Reserve one run and atomically initialize its first transition.

        A committed reservation survives interruption before run creation. A
        retry finishes an empty database and verifies any already saved run.
        """

        request = _request_id(request_id)
        plan = _digest(plan_sha256, "plan_sha256")
        if not isinstance(policy_bytes, bytes) or not 1 <= len(policy_bytes) <= _MAX_EVIDENCE_BYTES:
            raise ValueError("policy_bytes must be bounded bytes")
        clean_payloads = _payloads(initial_payloads)
        policy_binding = policy_bytes
        if clean_payloads:
            payload_binding = json.dumps(
                [(label, digest) for label, (digest, _raw) in sorted(clean_payloads.items())],
                separators=(",", ":"),
            ).encode("utf-8")
            policy_binding += b"\x00" + payload_binding
        policy_digest = hashlib.sha256(policy_binding).hexdigest()
        clean_handoff = _handoff(handoff)
        if not callable(evidence_for_run):
            raise TypeError("evidence_for_run must be callable")
        try:
            self._prepare_shared_capacity(immutable=False)
            with self._reservation_connection() as db:
                if self._capacity_root is None:
                    self._reservation_schema(db)
                else:
                    self._reservation_schema(db, allow_migration=False, allow_fresh=True)
                run_id = self._reserve_request(db, request, plan, policy_digest)

                db.execute("BEGIN IMMEDIATE")  # Serialize recovery and creation for this checkout.
                try:
                    row = db.execute(
                        """SELECT run_id, plan_sha256, policy_sha256, snapshot_sha256, retention_state
                           FROM requests WHERE request_id = ?""",
                        (request,),
                    ).fetchone()
                    if row is not None and row[-1] == "deleting":
                        raise RunIdempotencyExpired("request_id belongs to a retiring run")
                    if row != (run_id, plan, policy_digest, self.snapshot_sha256, "active"):
                        raise RunIntegrityError("reservation changed during initialization")
                    evidence = evidence_for_run(run_id)
                    evidence_digest, _source = _evidence(evidence)
                    self._create_run_files(run_id, recover=True)
                    with self._connection(run_id, write=True) as run_db:
                        saved_version = run_db.execute("PRAGMA user_version").fetchone()[0]
                        if saved_version == 0:
                            if run_db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone() is not None:
                                raise RunIntegrityError("incomplete run schema")
                            self._initialize(
                                run_db,
                                run_id,
                                self.checkout_key,
                                self._checkout_identity,
                                self.snapshot_sha256,
                                plan,
                                (clean_handoff, evidence_digest, evidence),
                                clean_payloads,
                            )
                        elif saved_version not in (1, 2):
                            raise RunIntegrityError("incompatible database version")
                    run = self.read_run(run_id)
                    if (
                        run["version"] < 1
                        or run["plan_sha256"] != plan
                        or run["handoffs"][0] != clean_handoff
                        or run["history"][0]["evidence_sha256"] != evidence_digest
                    ):
                        raise RunIntegrityError("reserved run policy mismatch")
                    saved_evidence = next(
                        (item["json"].encode("utf-8") for item in run["evidence"] if item["sha256"] == evidence_digest),
                        None,
                    )
                    if saved_evidence != evidence:
                        raise RunIntegrityError("reserved run policy bytes changed")
                    saved_payloads = {
                        item["label"]: item["sha256"] for item in run.get("payloads", []) if item["version"] == 1
                    }
                    expected_payloads = {label: digest for label, (digest, _raw) in clean_payloads.items()}
                    if saved_payloads != expected_payloads:
                        raise RunIntegrityError("reserved run payload mismatch")
                    for label, (_digest_value, raw) in clean_payloads.items():
                        if self.read_payload(run_id, label) != raw:
                            raise RunIntegrityError("reserved run payload bytes changed")
                    db.commit()
                    return run
                except BaseException:
                    db.rollback()
                    raise
        except sqlite3.IntegrityError as error:
            raise RunIntegrityError("reservation constraint failed") from error
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "reservation operation failed") from error

    def reservation_records(self) -> list[dict[str, Any]]:
        """Return the bounded reservation metadata used to build a retention plan."""

        try:
            with self._reservation_connection(read_only=True) as db:
                self._reservation_schema(db, allow_migration=False)
                rows = db.execute(
                    """SELECT request_id, run_id, plan_sha256, policy_sha256, snapshot_sha256,
                              created_at_ns, retention_state, retention_digest
                       FROM requests ORDER BY request_id LIMIT ?""",
                    (_MAX_TOMBSTONES + 1,),
                ).fetchall()
                if len(rows) > _MAX_TOMBSTONES:
                    raise RunCapacityExceeded("legacy reservation count exceeds bounded retirement capacity")
                result = []
                for row in rows:
                    request, run_id, plan, policy, snapshot, created, state, retirement = row
                    if (
                        not isinstance(request, str)
                        or not isinstance(run_id, str)
                        or _RUN_ID.fullmatch(run_id) is None
                        or any(
                            not isinstance(value, str) or _DIGEST.fullmatch(value) is None
                            for value in (plan, policy, snapshot)
                        )
                        or type(created) is not int
                        or created < 0
                        or state not in ("active", "deleting")
                        or (
                            retirement is not None
                            and (not isinstance(retirement, str) or _DIGEST.fullmatch(retirement) is None)
                        )
                    ):
                        raise RunIntegrityError("invalid saved reservation")
                    result.append(
                        {
                            "request_id": request,
                            "run_id": run_id,
                            "plan_sha256": plan,
                            "policy_sha256": policy,
                            "snapshot_sha256": snapshot,
                            "created_at_ns": created,
                            "retention_state": state,
                            "retention_digest": retirement,
                        }
                    )
                return result
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "reservation listing failed") from error

    def retirement_progress(self, retirement_digest: str) -> dict[str, Any]:
        """Return bounded durable progress for one digest-bound retirement."""

        digest = _digest(retirement_digest, "retirement_digest")
        try:
            if self._capacity_root is None:
                try:
                    with self._reservation_connection(read_only=True, missing_is_not_found=True) as local:
                        self._reservation_schema(local, allow_migration=False, allow_unbound_v3=True)
                except RunNotFound:
                    return {"retired": 0, "pending": [], "tombstones": []}
            self.preflight_bound_capacity_store(immutable=True)
            intents = []
            if self._capacity_root is not None:
                with self._capacity_read_connection() as capacity:
                    capacity.execute("BEGIN")
                    self._capacity_schema(capacity)
                    self._require_capacity_ready(capacity)
                    self._require_bound_capacity_store(capacity)
                    intents = capacity.execute(
                        """SELECT request_id, run_id, plan_sha256, policy_sha256, snapshot_sha256, created_at_ns
                           FROM requests WHERE store_key = ? AND state = 'retiring' AND retirement_digest = ?
                           ORDER BY request_id LIMIT ?""",
                        (self._capacity_store_key, digest, _MAX_TOMBSTONES + 1),
                    ).fetchall()
                    if len(intents) > _MAX_TOMBSTONES:
                        raise RunCapacityExceeded("retirement progress exceeds bounded capacity")

            # Read shared intent first and release that connection before reading
            # local progress. Concurrent publication can advance an observed
            # intent to a local tombstone between the two reads.
            with self._reservation_connection(read_only=True) as db:
                self._reservation_schema(db, allow_migration=False, allow_unbound_v3=True)
                db.execute("BEGIN")
                tombstones = db.execute(
                    """SELECT request_id, run_id FROM tombstones WHERE retirement_digest = ?
                       ORDER BY request_id LIMIT ?""",
                    (digest, _MAX_TOMBSTONES + 1),
                ).fetchall()
                rows = db.execute(
                    """SELECT request_id, run_id, plan_sha256, policy_sha256, snapshot_sha256, created_at_ns,
                              retention_state, retention_digest FROM requests
                       WHERE retention_state = 'deleting' AND retention_digest = ?
                       ORDER BY request_id LIMIT ?""",
                    (digest, _MAX_TOMBSTONES + 1),
                ).fetchall()
                if len(tombstones) + len(rows) > _MAX_TOMBSTONES:
                    raise RunCapacityExceeded("retirement progress exceeds bounded capacity")
                try:
                    for request, run_id in tombstones:
                        _request_id(request)
                        _run_id(run_id)
                except ValueError as error:
                    raise RunIntegrityError("invalid saved retirement tombstone") from error

                completed = dict(tombstones)
                pending = {row[0]: row for row in rows}
                for intent in intents:
                    request, run_id = intent[:2]
                    if request in completed:
                        if completed[request] != run_id or request in pending:
                            raise RunIntegrityError("shared retirement tombstone binding changed")
                        continue
                    row = pending.get(request)
                    if row is None:
                        row = db.execute(
                            """SELECT request_id, run_id, plan_sha256, policy_sha256, snapshot_sha256, created_at_ns,
                                      retention_state, retention_digest FROM requests WHERE request_id = ?""",
                            (request,),
                        ).fetchone()
                    if row is None or row[:6] != intent or row[6:] not in (("active", None), ("deleting", digest)):
                        raise RunIntegrityError("shared retirement intent binding changed")
                    pending[request] = row
                if len(completed) + len(pending) > _MAX_TOMBSTONES:
                    raise RunCapacityExceeded("retirement progress exceeds bounded capacity")

                candidates = []
                for request in sorted(pending):
                    row = pending[request]
                    _validate_capacity_request(row)
                    request, run_id, plan, policy, snapshot, created, _state, _retirement = row
                    candidates.append(
                        {
                            "request_id": request,
                            "run_id": run_id,
                            "plan_sha256": plan,
                            "policy_sha256": policy,
                            "snapshot_sha256": snapshot,
                            "created_at_ns": created,
                        }
                    )
                return {"retired": len(tombstones), "pending": candidates, "tombstones": tombstones}
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "retirement progress lookup failed") from error

    def recover_retirement(self, retirement_digest: str) -> int:
        """Finish publishing and deleting the reservations for a reviewed digest."""

        progress = self.retirement_progress(retirement_digest)
        try:
            for request, run_id in progress["tombstones"]:
                self._publish_local_retirement(request, run_id, retirement_digest)
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "retirement publication failed") from error
        retired = progress["retired"]
        if progress["pending"]:
            result = self.retire_reservations(retirement_digest, progress["pending"], recovering=True)
            retired += result["retired"]
        return retired

    def _retention_checkpoint(self, checkpoint: str, run_id: str) -> None:
        """Test hook for simulating process loss at durable retention boundaries."""

    @staticmethod
    def _acquire_evaluation_lock(directory_fd: int) -> int:
        try:
            lock_fd = os.open(
                _EVALUATION_LOCK_NAME,
                os.O_RDWR | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=directory_fd,
            )
        except FileNotFoundError:
            return -1
        try:
            _file_metadata(os.fstat(lock_fd))
            try:
                import fcntl

                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise RunConflict("evaluation claim is still active") from error
            lock_metadata = os.stat(_EVALUATION_LOCK_NAME, dir_fd=directory_fd, follow_symlinks=False)
            _file_metadata(lock_metadata)
            if _identity(lock_metadata) != _identity(os.fstat(lock_fd)):
                raise RunIntegrityError("evaluation lock changed")
            return lock_fd
        except BaseException:
            os.close(lock_fd)
            raise

    def _quarantine_run(self, run_id: str) -> None:
        self._check_checkout()
        root_fd = namespace_fd = run_fd = evaluation_lock_fd = -1
        quarantine = ".retired-" + _run_id(run_id)
        try:
            root_fd = open_directory_no_symlinks(self.state_root)
            _private_dir(root_fd)
            if _identity(os.fstat(root_fd)) != self._root_identity:
                raise RunIntegrityError("private state root changed")
            namespace_fd = os.open(self.checkout_key, _DIR_FLAGS, dir_fd=root_fd)
            _private_dir(namespace_fd)
            try:
                run_fd = os.open(run_id, _DIR_FLAGS, dir_fd=namespace_fd)
            except FileNotFoundError:
                run_fd = -1
            if run_fd >= 0:
                _private_dir(run_fd)
                self._check_run_path(run_id, run_fd)
                evaluation_lock_fd = self._acquire_evaluation_lock(run_fd)
                try:
                    existing = os.open(quarantine, _DIR_FLAGS, dir_fd=namespace_fd)
                except FileNotFoundError:
                    existing = -1
                if existing >= 0:
                    os.close(existing)
                    raise RunIntegrityError("retired run path already exists")
                os.rename(run_id, quarantine, src_dir_fd=namespace_fd, dst_dir_fd=namespace_fd)
            try:
                retired_fd = os.open(quarantine, _DIR_FLAGS, dir_fd=namespace_fd)
            except FileNotFoundError:
                return
            try:
                _private_dir(retired_fd)
                if run_fd >= 0 and _identity(os.fstat(retired_fd)) != _identity(os.fstat(run_fd)):
                    raise RunIntegrityError("retired run directory changed")
                reopened = open_directory_no_symlinks(self.state_root / self.checkout_key / quarantine)
                try:
                    _private_dir(reopened)
                    if _identity(os.fstat(reopened)) != _identity(os.fstat(retired_fd)):
                        raise RunIntegrityError("retired run directory changed")
                finally:
                    os.close(reopened)
                self._check_checkout()
                if evaluation_lock_fd < 0:
                    evaluation_lock_fd = self._acquire_evaluation_lock(retired_fd)
                names = os.listdir(retired_fd)
                allowed = (_DB_NAME, _DB_NAME + "-journal", _EVALUATION_LOCK_NAME)
                if any(name not in allowed for name in names):
                    raise RunIntegrityError("retired run contains unexpected files")
                for name in names:
                    metadata = os.stat(name, dir_fd=retired_fd, follow_symlinks=False)
                    _file_metadata(metadata)
                    if name == _EVALUATION_LOCK_NAME and (
                        evaluation_lock_fd < 0 or _identity(metadata) != _identity(os.fstat(evaluation_lock_fd))
                    ):
                        raise RunIntegrityError("evaluation lock changed")
                for name in names:
                    os.unlink(name, dir_fd=retired_fd)
            finally:
                os.close(retired_fd)
            os.rmdir(quarantine, dir_fd=namespace_fd)
        except (OSError, SecureDirectoryError) as error:
            raise RunStoreError("retired run cleanup failed") from error
        finally:
            for fd in (evaluation_lock_fd, run_fd, namespace_fd, root_fd):
                if fd >= 0:
                    os.close(fd)

    def retire_reservations(
        self, retirement_digest: str, candidates: list[dict[str, Any]], *, recovering: bool = False
    ) -> dict[str, Any]:
        """Retire a reviewed batch or finish existing intents for its digest."""

        if len(candidates) > _MAX_TOMBSTONES:
            raise RunCapacityExceeded("retention candidate capacity exceeded")
        digest = _digest(retirement_digest, "retirement_digest")
        expected: dict[str, tuple[str, int, int | None]] = {}
        reviewed_bindings: dict[str, tuple[str, str, str, str, int]] = {}
        for item in candidates:
            if not isinstance(item, dict):
                raise ValueError("retention candidates must be objects")
            request = _request_id(item.get("request_id"))
            run_id = _run_id(item.get("run_id"))
            created = item.get("created_at_ns")
            version = item.get("version")
            if type(created) is not int or created < 0 or request in expected:
                raise ValueError("invalid retention candidate")
            if version is not None and (type(version) is not int or version < 1):
                raise ValueError("invalid retention candidate version")
            expected[request] = (run_id, created, version)
            reviewed = tuple(item.get(name) for name in ("plan_sha256", "policy_sha256", "snapshot_sha256"))
            if any(value is not None for value in reviewed):
                if any(value is None for value in reviewed):
                    raise ValueError("incomplete retention candidate binding")
                plan, policy, snapshot = (
                    _digest(value, name)
                    for value, name in zip(
                        reviewed,
                        ("plan_sha256", "policy_sha256", "snapshot_sha256"),
                        strict=True,
                    )
                )
                reviewed_bindings[request] = (run_id, plan, policy, snapshot, created)
        if self._capacity_root is not None:
            # Retirement is a shared-capacity writer too.  Require the
            # operator-attested pool before opening or migrating the local
            # reservation index so a missing/unready pool cannot turn a
            # rejected retention apply into local mutation.
            self._prepare_shared_capacity()
            with self._capacity_read_connection() as capacity:
                self._capacity_schema(capacity)
                self._require_capacity_ready(capacity)
                self._require_bound_capacity_store(capacity)
        try:
            # Lock each live run before accessing the shared and local
            # reservation indexes. Transitions take the same run lock before
            # checking either fence, so validation and marking share one order.
            with ExitStack() as run_locks:
                with self._reservation_connection() as probe:
                    self._reservation_schema(probe)
                    saved = {
                        row[0]: (row[1], row[2], row[3], row[4], row[5])
                        for row in probe.execute(
                            """SELECT request_id, run_id, created_at_ns, snapshot_sha256,
                                      retention_state, retention_digest
                               FROM requests"""
                        ).fetchall()
                    }
                    retired = {
                        row[0]: (row[1], row[2])
                        for row in probe.execute(
                            "SELECT request_id, run_id, retirement_digest FROM tombstones"
                        ).fetchall()
                    }
                    retired_rows = {
                        row[0]: (row[1], row[2], row[3])
                        for row in probe.execute(
                            "SELECT request_id, run_id, retired_at_ns, retirement_digest FROM tombstones"
                        ).fetchall()
                    }
                    bindings = {
                        row[0]: (row[1], row[2], row[3], row[4], row[5])
                        for row in probe.execute(
                            """SELECT request_id, run_id, plan_sha256, policy_sha256,
                                      snapshot_sha256, created_at_ns FROM requests"""
                        ).fetchall()
                    }
                    local_tombstones = len(retired)
                    local_deleting = sum(row[3] == "deleting" for row in saved.values())
                candidate_stores: dict[str, RunStore] = {}
                new_local_tombstones = 0
                for request, (run_id, created, version) in expected.items():
                    if retired.get(request) == (run_id, digest):
                        continue
                    row = saved.get(request)
                    if row is None:
                        raise RunConflict("retention plan no longer matches saved reservations")
                    saved_run_id, saved_created, saved_snapshot, retention_state, retention_digest = row
                    if not isinstance(saved_snapshot, str) or _DIGEST.fullmatch(saved_snapshot) is None:
                        raise RunIntegrityError("invalid saved reservation")
                    candidate_store = RunStore(
                        self.state_root,
                        self.checkout_dir,
                        saved_snapshot,
                        capacity_root=self._capacity_root,
                        capacity_scope=self._capacity_scope,
                    )
                    candidate_stores[request] = candidate_store
                    if row == (run_id, created, saved_snapshot, "deleting", digest):
                        continue
                    if (saved_run_id, saved_created, retention_state, retention_digest) != (
                        run_id,
                        created,
                        "active",
                        None,
                    ):
                        raise RunConflict("retention plan no longer matches saved reservations")
                    if version is None and (not recovering or self._capacity_root is None):
                        raise RunConflict("retention plan no longer matches saved reservations")
                    run_db = run_locks.enter_context(candidate_store._connection(run_id, write=True))
                    run_db.execute("BEGIN IMMEDIATE")
                    current = candidate_store._load(run_db, run_id)
                    # Recovery can skip the reviewed version only because the
                    # shared transaction below requires the existing exact intent.
                    if version is not None and current["version"] != version:
                        raise RunConflict("retention plan no longer matches saved run version")
                    new_local_tombstones += 1

                if local_tombstones + local_deleting + new_local_tombstones > _MAX_TOMBSTONES:
                    raise RunCapacityExceeded("retention tombstone capacity exhausted")

                self._claim_shared_retirement(
                    digest,
                    expected,
                    bindings,
                    reviewed_bindings,
                    retired,
                    retired_rows,
                    recovering,
                )
                if self._capacity_root is not None:
                    for run_id, _created, _version in expected.values():
                        self._capacity_checkpoint("retiring", run_id)

                with self._reservation_connection() as db:
                    self._reservation_schema(db)
                    db.execute("BEGIN IMMEDIATE")
                    try:
                        tombstones = db.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0]
                        deleting = db.execute(
                            "SELECT COUNT(*) FROM requests WHERE retention_state = 'deleting'"
                        ).fetchone()[0]
                        new_count = 0
                        candidate_states: dict[str, str] = {}
                        for request, (run_id, created, _version) in expected.items():
                            tombstone = db.execute(
                                "SELECT run_id, retirement_digest FROM tombstones WHERE request_id = ?", (request,)
                            ).fetchone()
                            if tombstone is not None:
                                if tombstone != (run_id, digest):
                                    raise RunConflict("retention candidate already retired by another plan")
                                candidate_states[request] = "retired"
                                continue
                            row = db.execute(
                                """SELECT run_id, created_at_ns, snapshot_sha256,
                                          retention_state, retention_digest
                                   FROM requests WHERE request_id = ?""",
                                (request,),
                            ).fetchone()
                            saved_snapshot = saved[request][2]
                            if row == (run_id, created, saved_snapshot, "active", None):
                                candidate_states[request] = "active"
                                new_count += 1
                            elif row == (run_id, created, saved_snapshot, "deleting", digest):
                                candidate_states[request] = "deleting"
                            else:
                                raise RunConflict("retention plan no longer matches saved reservations")
                        if tombstones + deleting + new_count > _MAX_TOMBSTONES:
                            raise RunCapacityExceeded("retention tombstone capacity exhausted")
                        for request in expected:
                            state = candidate_states[request]
                            if state in ("retired", "deleting"):
                                continue
                            db.execute(
                                """UPDATE requests SET retention_state = 'deleting', retention_digest = ?
                                   WHERE request_id = ?""",
                                (digest, request),
                            )
                        db.commit()
                    except BaseException:
                        db.rollback()
                        raise
            for request, (run_id, _created, _version) in expected.items():
                self._retention_checkpoint("marked", run_id)
                candidate_stores.get(request, self)._quarantine_run(run_id)
                self._retention_checkpoint("quarantined", run_id)
                with self._reservation_connection() as db:
                    self._reservation_schema(db)
                    db.execute("BEGIN IMMEDIATE")
                    try:
                        row = db.execute(
                            "SELECT retention_state, retention_digest FROM requests WHERE request_id = ? AND run_id = ?",
                            (request, run_id),
                        ).fetchone()
                        if row is not None:
                            if row != ("deleting", digest):
                                raise RunConflict("retirement state changed")
                            db.execute(
                                "INSERT INTO tombstones VALUES (?, ?, ?, ?)",
                                (request, run_id, time.time_ns(), digest),
                            )
                            db.execute("DELETE FROM requests WHERE request_id = ?", (request,))
                        db.commit()
                    except BaseException:
                        db.rollback()
                        raise
                if self._capacity_root is not None:
                    self._capacity_checkpoint("local_retired", run_id)
                self._publish_local_retirement(request, run_id, digest)
                self._capacity_checkpoint("retired", run_id)
                self._retention_checkpoint("finalized", run_id)
            return {"retired": len(expected), "retirement_digest": digest}
        except sqlite3.IntegrityError as error:
            raise RunIntegrityError("retention constraint failed") from error
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "retention operation failed") from error

    def _ensure_run_active(self, run_id: str) -> None:
        """Reject mutations after retention has durably claimed a reserved run."""

        # An ordinarily reopened store learns its saved capacity binding here.
        # Release the local index before opening the shared pool.
        with self._reservation_connection() as db:
            self._reservation_schema(db)
            row = db.execute("SELECT retention_state FROM requests WHERE run_id = ?", (run_id,)).fetchone()
            if row == ("deleting",):
                raise RunIdempotencyExpired("run is being retired")

        # The caller holds the run write lock used to claim shared retirement.
        # SQLite must honor the pool's locks while reading the committed fence.
        if self._capacity_root is not None:
            with self._capacity_read_connection(immutable=False) as capacity:
                capacity.execute("BEGIN")
                self._capacity_schema(capacity)
                self._require_capacity_ready(capacity)
                self._require_bound_capacity_store(capacity)
                parameters = (self._capacity_store_key, run_id)
                fenced = capacity.execute(
                    """SELECT EXISTS (
                           SELECT 1 FROM requests WHERE store_key = ? AND run_id = ? AND state = 'retiring'
                       ) OR EXISTS (
                           SELECT 1 FROM tombstones WHERE store_key = ? AND run_id = ?
                       )""",
                    (*parameters, *parameters),
                ).fetchone()
                if fenced == (1,):
                    raise RunIdempotencyExpired("run is being retired")

    def _load(self, db: sqlite3.Connection, run_id: str) -> dict[str, Any]:
        schema_version = db.execute("PRAGMA user_version").fetchone()[0]
        if schema_version not in (1, 2):
            raise RunIntegrityError("incompatible database version")
        if db.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
            raise RunIntegrityError("database integrity check failed")
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RunIntegrityError("database foreign key check failed")
        rows = db.execute(
            "SELECT run_id, checkout_key, checkout_dev, checkout_ino, snapshot_sha256, plan_sha256, version FROM binding LIMIT 2"
        ).fetchall()
        if len(rows) != 1:
            raise RunIntegrityError("invalid run binding")
        saved_id, key, dev, ino, snapshot, plan, version = rows[0]
        if (
            saved_id != run_id
            or key != self.checkout_key
            or dev != str(self._checkout_identity[0])
            or ino != str(self._checkout_identity[1])
            or snapshot != self.snapshot_sha256
            or not isinstance(plan, str)
            or _DIGEST.fullmatch(plan) is None
            or type(version) is not int
            or not 0 <= version <= _MAX_TRANSITIONS
        ):
            raise RunIntegrityError("run binding drift or corruption")
        handoff_rows = db.execute(
            "SELECT handoff_id, from_actor, to_actor, sequence FROM handoffs ORDER BY sequence LIMIT 1025"
        ).fetchall()
        evidence_rows = db.execute("SELECT sha256, json_bytes FROM evidence LIMIT 1025").fetchall()
        history_rows = db.execute(
            "SELECT version, handoff_id, evidence_sha256, status FROM history ORDER BY version LIMIT 1025"
        ).fetchall()
        if len(history_rows) != version or len(handoff_rows) != version or len(evidence_rows) > version:
            raise RunIntegrityError("inconsistent run row counts")
        handoffs = []
        for index, (handoff_id, from_actor, to_actor, sequence) in enumerate(handoff_rows, 1):
            try:
                handoff = _handoff({"handoff_id": handoff_id, "from_actor": from_actor, "to_actor": to_actor})
            except ValueError as error:
                raise RunIntegrityError("invalid saved handoff") from error
            if sequence != index:
                raise RunIntegrityError("noncontiguous handoffs")
            handoffs.append(handoff)
        evidence_by_hash = {}
        for digest, raw in evidence_rows:
            if not isinstance(raw, bytes) or not isinstance(digest, str):
                raise RunIntegrityError("invalid saved evidence")
            try:
                actual, source = _evidence(raw)
            except ValueError as error:
                raise RunIntegrityError("invalid saved evidence") from error
            if digest != actual:
                raise RunIntegrityError("evidence digest mismatch")
            evidence_by_hash[digest] = source
        history = []
        evidence = []
        seen = set()
        for index, (saved_version, handoff_id, digest, status) in enumerate(history_rows, 1):
            if (
                saved_version != index
                or handoff_id != handoffs[index - 1]["handoff_id"]
                or digest not in evidence_by_hash
                or status != "recorded"
            ):
                raise RunIntegrityError("invalid saved history")
            history.append(
                {"version": index, "handoff_id": handoff_id, "evidence_sha256": digest, "status": "recorded"}
            )
            if digest not in seen:
                evidence.append({"sha256": digest, "json": evidence_by_hash[digest]})
                seen.add(digest)
        if len(seen) != len(evidence_by_hash):
            raise RunIntegrityError("orphan evidence record")
        result = {
            "schema_version": "cops.orchestration-run/v1",
            "run_id": run_id,
            "version": version,
            "snapshot_sha256": snapshot,
            "plan_sha256": plan,
            "handoffs": handoffs,
            "history": history,
            "evidence": evidence,
        }
        if schema_version == 2:
            rows = db.execute(
                "SELECT label, sha256, json_bytes, transition_version FROM payloads ORDER BY label LIMIT 17"
            ).fetchall()
            if not rows or len(rows) > _MAX_PAYLOADS:
                raise RunIntegrityError("invalid payload count")
            metadata = []
            for label, digest, raw, transition_version in rows:
                try:
                    verified = _payloads({label: raw})
                except ValueError as error:
                    raise RunIntegrityError("invalid saved payload") from error
                if (
                    digest != verified[label][0]
                    or type(transition_version) is not int
                    or not 1 <= transition_version <= version
                ):
                    raise RunIntegrityError("payload binding changed")
                metadata.append({"label": label, "sha256": digest, "size": len(raw), "version": transition_version})
            result["payloads"] = metadata
        return result

    def read_run(self, run_id: str) -> dict[str, Any]:
        _run_id(run_id)
        try:
            with self._connection(run_id, write=False) as db:
                db.execute("BEGIN")
                try:
                    return self._load(db, run_id)
                finally:
                    db.rollback()
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "saved run could not be read") from error

    def read_payload(self, run_id: str, label: str) -> bytes:
        """Read a verified immutable document bound to one run transition."""

        _run_id(run_id)
        clean_label = _label(label, "payload label")
        try:
            with self._connection(run_id, write=False) as db:
                db.execute("BEGIN")
                try:
                    run = self._load(db, run_id)
                    if not any(item["label"] == clean_label for item in run.get("payloads", [])):
                        raise RunNotFound("payload not found")
                    row = db.execute("SELECT json_bytes FROM payloads WHERE label = ?", (clean_label,)).fetchone()
                    if row is None or not isinstance(row[0], bytes):
                        raise RunIntegrityError("payload disappeared")
                    return row[0]
                finally:
                    db.rollback()
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "saved payload could not be read") from error

    def append_transition(
        self,
        run_id: str,
        expected_version: int,
        handoff: dict[str, str],
        evidence: bytes,
        *,
        payloads: dict[str, bytes] | None = None,
    ) -> dict[str, Any]:
        _run_id(run_id)
        if type(expected_version) is not int or not 0 <= expected_version < _MAX_TRANSITIONS:
            raise ValueError("expected_version is outside the supported range")
        clean_handoff = _handoff(handoff)
        digest, _source = _evidence(evidence)
        clean_payloads = _payloads(payloads)
        self.preflight_bound_capacity_store(immutable=False)
        try:
            with self._connection(run_id, write=True) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    self._ensure_run_active(run_id)
                    current = self._load(db, run_id)
                    if clean_payloads and "payloads" not in current:
                        raise RunConflict("run does not support payloads")
                    if len(current.get("payloads", [])) + len(clean_payloads) > _MAX_PAYLOADS:
                        raise RunConflict("run payload limit reached")
                    if current["version"] != expected_version or any(
                        saved["handoff_id"] == clean_handoff["handoff_id"] for saved in current["handoffs"]
                    ):
                        raise RunConflict("version or handoff conflict")
                    db.execute("INSERT OR IGNORE INTO evidence(sha256, json_bytes) VALUES (?, ?)", (digest, evidence))
                    stored = db.execute("SELECT json_bytes FROM evidence WHERE sha256 = ?", (digest,)).fetchone()
                    if stored is None or stored[0] != evidence:
                        raise RunIntegrityError("evidence digest collision or corruption")
                    next_version = expected_version + 1
                    db.execute(
                        "INSERT INTO handoffs(handoff_id, from_actor, to_actor, sequence) VALUES (?, ?, ?, ?)",
                        (
                            clean_handoff["handoff_id"],
                            clean_handoff["from_actor"],
                            clean_handoff["to_actor"],
                            next_version,
                        ),
                    )
                    db.execute(
                        "INSERT INTO history(version, handoff_id, evidence_sha256, status) VALUES (?, ?, ?, 'recorded')",
                        (next_version, clean_handoff["handoff_id"], digest),
                    )
                    changed = db.execute(
                        "UPDATE binding SET version = ? WHERE singleton = 1 AND version = ?",
                        (next_version, expected_version),
                    )
                    if changed.rowcount != 1:
                        raise RunConflict("version conflict")
                    for label, (payload_digest, raw) in clean_payloads.items():
                        db.execute(
                            "INSERT INTO payloads(label, sha256, json_bytes, transition_version) VALUES (?, ?, ?, ?)",
                            (label, payload_digest, raw, next_version),
                        )
                    db.commit()
                except BaseException:
                    db.rollback()
                    raise
            return self.read_run(run_id)
        except sqlite3.IntegrityError as error:
            raise RunConflict("handoff conflict") from error
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "run transition failed") from error
