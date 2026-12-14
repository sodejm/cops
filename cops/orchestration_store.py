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
from collections.abc import Callable, Iterator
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
_MAX_TRANSITIONS = 1024
_MAX_EVIDENCE_BYTES = 65536
_MAX_PAYLOAD_BYTES = 8 * 1024 * 1024
_MAX_PAYLOADS = 16
_MAX_RESERVATIONS = 64
_MAX_TOMBSTONES = 1024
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


def _absolute_path(value: Path | str, name: str) -> Path:
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(f"{name} must be an absolute path without parent traversal")
    return path


def _private_dir(fd: int) -> None:
    metadata = os.fstat(fd)
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise RunStoreError("unsafe private directory")


def _file_metadata(metadata: os.stat_result) -> None:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o600
        or metadata.st_nlink != 1
    ):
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
    ) -> None:
        if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
            raise RunStoreError("safe POSIX directory access is unavailable")
        if type(recover_reads) is not bool:
            raise ValueError("recover_reads must be a boolean")
        self.state_root = _absolute_path(state_root, "state_root")
        self.checkout_dir = _absolute_path(checkout_dir, "checkout_dir")
        self.snapshot_sha256 = _digest(snapshot_sha256, "snapshot_sha256")
        self._recover_reads = recover_reads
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
        except (OSError, SecureDirectoryError) as error:
            raise RunStoreError("private run storage is unavailable") from error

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
    def _check_sidecars(run_fd: int, name: str = _DB_NAME) -> None:
        for suffix in ("-journal", "-wal", "-shm"):
            try:
                metadata = os.stat(name + suffix, dir_fd=run_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if suffix != "-journal":
                raise RunStoreError("unexpected SQLite sidecar")
            _file_metadata(metadata)

    @contextmanager
    def _connection(self, run_id: str, *, write: bool) -> Iterator[sqlite3.Connection]:
        """Open one verified database; callers manage their own transactions."""

        db_fd = -1
        with self._directory(run_id) as run_fd:
            try:
                self._check_sidecars(run_fd)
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
                    self._check_sidecars(run_fd)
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
        run_id = secrets.token_hex(16)
        self._create_run_files(run_id)
        try:
            with self._connection(run_id, write=True) as db:
                self._initialize(db, run_id, self.checkout_key, self._checkout_identity, self.snapshot_sha256, plan)
            return self.read_run(run_id)
        except sqlite3.Error as error:
            raise RunIntegrityError("database initialization failed") from error

    @contextmanager
    def _reservation_connection(self, *, read_only: bool = False) -> Iterator[sqlite3.Connection]:
        """Open the private checkout reservation index with the run-store safeguards."""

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
            namespace_fd = os.open(self.checkout_key, _DIR_FLAGS, dir_fd=root_fd)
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
                file_fd = os.open(_RESERVATIONS_NAME, _OPEN_FLAGS, dir_fd=namespace_fd)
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
            self._check_sidecars(namespace_fd, _RESERVATIONS_NAME)
            mode = "ro" if read_only else "rw"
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
                self._check_sidecars(namespace_fd, _RESERVATIONS_NAME)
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

    def _reservation_schema(self, db: sqlite3.Connection, *, allow_migration: bool = True) -> None:
        """Bind the index to this checkout and each reservation to its snapshot."""

        db.execute("BEGIN IMMEDIATE" if allow_migration else "BEGIN")
        try:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if not allow_migration and version in (0, 1, 2):
                raise RunIntegrityError("reservation schema migration required")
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
                db.execute("UPDATE requests SET created_at_ns = ?", (time.time_ns(),))
                db.execute("""ALTER TABLE requests ADD COLUMN retention_state TEXT NOT NULL DEFAULT 'active'
                    CHECK (retention_state IN ('active', 'deleting'))""")
                db.execute("ALTER TABLE requests ADD COLUMN retention_digest TEXT")
                db.execute("""CREATE TABLE tombstones (
                    request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL UNIQUE,
                    retired_at_ns INTEGER NOT NULL, retirement_digest TEXT NOT NULL
                )""")
                db.execute("PRAGMA user_version = 3")
            elif version not in (0, 1, 3):
                raise RunIntegrityError("incompatible reservation schema")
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
            with self._reservation_connection() as db:
                self._reservation_schema(db)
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
                        # Every durable idempotency reservation consumes the
                        # checkout-wide bound, including an interrupted
                        # initialization. Keep this count and insertion inside
                        # the same immediate transaction so concurrent callers
                        # cannot both claim the final slot.
                        occupied = db.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
                        if occupied >= _MAX_RESERVATIONS:
                            raise RunCapacityExceeded("reservation capacity exhausted")
                        run_id = secrets.token_hex(16)
                        db.execute(
                            """INSERT INTO requests
                               (request_id, run_id, plan_sha256, policy_sha256, snapshot_sha256, created_at_ns)
                               VALUES (?, ?, ?, ?, ?, ?)""",
                            (
                                request,
                                run_id,
                                plan,
                                policy_digest,
                                self.snapshot_sha256,
                                time.time_ns(),
                            ),
                        )
                    else:
                        run_id, saved_plan, saved_policy, saved_snapshot, retention_state = row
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
                            policy=policy_digest,
                            snapshot=self.snapshot_sha256,
                        )
                    db.commit()  # The reservation must outlive any interrupted run creation.
                except BaseException:
                    db.rollback()
                    raise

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
            with self._reservation_connection() as db:
                self._reservation_schema(db)
                retired = db.execute(
                    "SELECT COUNT(*) FROM tombstones WHERE retirement_digest = ?", (digest,)
                ).fetchone()[0]
                rows = db.execute(
                    """SELECT request_id, run_id, created_at_ns
                       FROM requests
                       WHERE retention_state = 'deleting' AND retention_digest = ?
                       ORDER BY request_id LIMIT ?""",
                    (digest, _MAX_TOMBSTONES + 1),
                ).fetchall()
                if retired > _MAX_TOMBSTONES or len(rows) > _MAX_TOMBSTONES:
                    raise RunCapacityExceeded("retirement progress exceeds bounded capacity")
                pending = []
                for request, run_id, created in rows:
                    if (
                        not isinstance(request, str)
                        or not isinstance(run_id, str)
                        or _RUN_ID.fullmatch(run_id) is None
                        or type(created) is not int
                        or created < 0
                    ):
                        raise RunIntegrityError("invalid saved retirement progress")
                    pending.append({"request_id": request, "run_id": run_id, "created_at_ns": created})
                return {"retired": retired, "pending": pending}
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "retirement progress lookup failed") from error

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

    def retire_reservations(self, retirement_digest: str, candidates: list[dict[str, Any]]) -> dict[str, Any]:
        """Retire an exact digest-bound batch and preserve its request keys forever."""

        digest = _digest(retirement_digest, "retirement_digest")
        expected: dict[str, tuple[str, int, int | None]] = {}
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
        try:
            # Lock each live run before the reservation index. Transitions use
            # the same run -> reservation order, so the version checked here
            # cannot change between plan validation and the durable mark.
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
                candidate_stores: dict[str, RunStore] = {}
                for request, (run_id, created, version) in expected.items():
                    if retired.get(request) == (run_id, digest):
                        continue
                    row = saved.get(request)
                    if row is None:
                        raise RunConflict("retention plan no longer matches saved reservations")
                    saved_run_id, saved_created, saved_snapshot, retention_state, retention_digest = row
                    if not isinstance(saved_snapshot, str) or _DIGEST.fullmatch(saved_snapshot) is None:
                        raise RunIntegrityError("invalid saved reservation")
                    candidate_store = RunStore(self.state_root, self.checkout_dir, saved_snapshot)
                    candidate_stores[request] = candidate_store
                    if row == (run_id, created, saved_snapshot, "deleting", digest):
                        continue
                    if (saved_run_id, saved_created, retention_state, retention_digest) != (
                        run_id,
                        created,
                        "active",
                        None,
                    ) or version is None:
                        raise RunConflict("retention plan no longer matches saved reservations")
                    run_db = run_locks.enter_context(candidate_store._connection(run_id, write=True))
                    run_db.execute("BEGIN IMMEDIATE")
                    current = candidate_store._load(run_db, run_id)
                    if current["version"] != version:
                        raise RunConflict("retention plan no longer matches saved run version")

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
                self._retention_checkpoint("finalized", run_id)
            return {"retired": len(expected), "retirement_digest": digest}
        except sqlite3.IntegrityError as error:
            raise RunIntegrityError("retention constraint failed") from error
        except sqlite3.Error as error:
            raise _sqlite_failure(error, "retention operation failed") from error

    def _ensure_run_active(self, run_id: str) -> None:
        """Reject mutations after retention has durably claimed a reserved run."""

        with self._reservation_connection() as db:
            self._reservation_schema(db)
            row = db.execute("SELECT retention_state FROM requests WHERE run_id = ?", (run_id,)).fetchone()
            if row == ("deleting",):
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
