"""Closed, offline Triad operations shared by the JSON CLI and stdio MCP."""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import sys
from pathlib import Path
from typing import Any

from cops.orchestration_store import RunStore, RunStoreError
from cops.triad_workflow import TriadWorkflow

_RESPONSE_VERSION = "cops.triad-response/v1"
_MAX_REQUEST_BYTES = 524288
_MAX_RESPONSE_BYTES = 1048576
_MAX_JSON_DEPTH = 16
_MAX_JSON_ITEMS = 4096
_REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_RUN_ID = re.compile(r"[0-9a-f]{32}\Z")

_PUBLIC_MESSAGES = {
    "invalid_request": "The request does not match the closed Triad schema.",
    "conflict": "The run changed or the request ID is already bound.",
    "idempotency_expired": "The idempotency key belongs to a retired run.",
    "not_found": "The run was not found.",
    "integrity_error": "The saved run failed integrity checks.",
    "storage_unavailable": "Private run storage is unavailable.",
    "result_too_large": "The verified result exceeds the response limit.",
    "internal_error": "The Triad operation could not be completed.",
}


def _schema(version: str, properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {"schema_version": {"type": "string", "const": version}, **properties},
        "required": ["schema_version", *required],
        "additionalProperties": False,
    }


_DEFINITIONS: dict[str, dict[str, Any]] = {
    "cops_start": {
        "description": "Start or recover a checkout-bound offline Triad review for a plan digest.",
        "input_schema": _schema(
            "cops.triad-start-request/v1",
            {
                "request_id": {
                    "type": "string",
                    "pattern": r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
                    "minLength": 1,
                    "maxLength": 128,
                },
                "plan_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
                "critical": {"type": "boolean"},
                "revision_limit": {"type": "integer", "minimum": 0, "maximum": 3},
            },
            ["request_id", "plan_sha256", "critical"],
        ),
        "owner": "host",
        "effects": ["Create or recover private review evidence in the host checkout."],
        "limits": {"revision_limit": "Critical 0-3, default 2; normal 0.", "execution_authorized": False},
        "retry": "Identical request IDs recover the same verified run; changed normalized inputs conflict.",
        "feature_reference": [
            "specs/headless-interface.spec.md",
            "specs/triad-workflow.spec.md",
            "specs/orchestration-run-store.spec.md",
        ],
    },
    "cops_advance": {
        "description": "Record one expected-role result at the verified run version.",
        "input_schema": _schema(
            "cops.triad-advance-request/v1",
            {
                "run_id": {"type": "string", "pattern": r"^[0-9a-f]{32}$"},
                "expected_version": {"type": "integer", "minimum": 0},
                "evidence_json": {
                    "type": "string",
                    "description": "Original UTF-8 cops.triad-result/v1 JSON, at most 65,536 bytes.",
                },
            },
            ["run_id", "expected_version", "evidence_json"],
        ),
        "owner": "host",
        "effects": ["Append one verified review evidence transition."],
        "limits": {"evidence_bytes": 65536, "execution_authorized": False},
        "retry": "A stale version conflicts; read status to reconcile a lost response.",
        "feature_reference": [
            "specs/headless-interface.spec.md",
            "specs/triad-workflow.spec.md",
            "specs/orchestration-run-store.spec.md",
        ],
    },
    "cops_status": {
        "description": "Replay and verify the current offline Triad review state.",
        "input_schema": _schema(
            "cops.triad-status-request/v1",
            {"run_id": {"type": "string", "pattern": r"^[0-9a-f]{32}$"}},
            ["run_id"],
        ),
        "owner": "host",
        "effects": ["Read and verify private review evidence without advancing it."],
        "limits": {"response_bytes": _MAX_RESPONSE_BYTES, "execution_authorized": False},
        "retry": "Read again to recover the latest verified version and handoff receipt.",
        "feature_reference": [
            "specs/headless-interface.spec.md",
            "specs/triad-workflow.spec.md",
            "specs/orchestration-run-store.spec.md",
        ],
    },
}
_OPERATIONS = {"start": "cops_start", "advance": "cops_advance", "status": "cops_status"}


class OperationError(Exception):
    """A request or response failed a public, bounded operation boundary."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def discovery() -> dict[str, dict[str, Any]]:
    """Return only static declarations; discovery cannot initialize storage."""

    return copy.deepcopy(_DEFINITIONS)


def tool_declarations() -> list[dict[str, Any]]:
    """Derive MCP declarations from the same allowlist used by CLI discovery."""

    return [
        {"name": name, "description": item["description"], "inputSchema": copy.deepcopy(item["input_schema"])}
        for name, item in _DEFINITIONS.items()
    ]


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise OperationError("invalid_request")
        value[key] = item
    return value


def _constant(_value: str) -> None:
    raise OperationError("invalid_request")


def _bounded_tree(node: Any, depth: int = 1, count: list[int] | None = None) -> None:
    if count is None:
        count = [0]
    if depth > _MAX_JSON_DEPTH:
        raise OperationError("invalid_request")
    if isinstance(node, (dict, list)):
        count[0] += len(node)
        if count[0] > _MAX_JSON_ITEMS:
            raise OperationError("invalid_request")
        for child in node.values() if isinstance(node, dict) else node:
            _bounded_tree(child, depth + 1, count)
    elif isinstance(node, float) and not math.isfinite(node):
        raise OperationError("invalid_request")


def parse_json_object(raw: bytes) -> dict[str, Any]:
    """Decode one bounded UTF-8 JSON object with no duplicate keys or NaN."""

    if not isinstance(raw, bytes) or not raw or len(raw) > _MAX_REQUEST_BYTES:
        raise OperationError("invalid_request")
    try:
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_pairs, parse_constant=_constant)
        _bounded_tree(value)
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as error:
        raise OperationError("invalid_request") from error
    if not isinstance(value, dict):
        raise OperationError("invalid_request")
    return value


def _require_fields(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise OperationError("invalid_request")
    fields = {
        "cops_start": (
            {"schema_version", "request_id", "plan_sha256", "critical"},
            {"revision_limit"},
            "cops.triad-start-request/v1",
        ),
        "cops_advance": (
            {"schema_version", "run_id", "expected_version", "evidence_json"},
            set(),
            "cops.triad-advance-request/v1",
        ),
        "cops_status": ({"schema_version", "run_id"}, set(), "cops.triad-status-request/v1"),
    }
    required, optional, version = fields[name]
    if not required <= set(value) or not set(value) <= required | optional or value["schema_version"] != version:
        raise OperationError("invalid_request")
    return value


def _validate(name: str, value: Any) -> dict[str, Any]:
    request = _require_fields(value, name)
    if name == "cops_start":
        if (
            not isinstance(request["request_id"], str)
            or _REQUEST_ID.fullmatch(request["request_id"]) is None
            or not isinstance(request["plan_sha256"], str)
            or _DIGEST.fullmatch(request["plan_sha256"]) is None
            or type(request["critical"]) is not bool
        ):
            raise OperationError("invalid_request")
        limit = request.get("revision_limit")
        if "revision_limit" in request and (
            type(limit) is not int or not 0 <= limit <= 3 or (not request["critical"] and limit != 0)
        ):
            raise OperationError("invalid_request")
    else:
        if not isinstance(request["run_id"], str) or _RUN_ID.fullmatch(request["run_id"]) is None:
            raise OperationError("invalid_request")
        if name == "cops_advance":
            evidence = request["evidence_json"]
            if (
                type(request["expected_version"]) is not int
                or request["expected_version"] < 0
                or not isinstance(evidence, str)
            ):
                raise OperationError("invalid_request")
            try:
                if len(evidence.encode("utf-8", "strict")) > 65536:
                    raise OperationError("invalid_request")
            except UnicodeError as error:
                raise OperationError("invalid_request") from error
    return request


def _state_dir() -> Path:
    configured = os.environ.get("XDG_STATE_HOME")
    if configured is not None:
        parent = Path(configured)
        if not configured or not parent.is_absolute() or ".." in parent.parts:
            raise OperationError("storage_unavailable")
    elif sys.platform == "darwin":
        parent = Path.home() / "Library" / "Application Support"
    else:
        parent = Path.home() / ".local" / "state"
    if not parent.is_dir():
        raise OperationError("storage_unavailable")
    return parent / "cops-triad"


def _snapshot_sha256() -> str:
    """Bind runs to deterministic bytes of the installed/source Triad runtime."""

    digest = hashlib.sha256()
    source_dir = Path(__file__).resolve().parent
    for name in (
        "evidence/filesystem.py",
        "orchestration_store.py",
        "triad_workflow.py",
        "triad_operations.py",
        "triad_cli.py",
        "triad_mcp.py",
    ):
        content = (source_dir / name).read_bytes()
        digest.update(name.encode("ascii") + b"\0" + len(content).to_bytes(8, "big") + content)
    return digest.hexdigest()


def _workflow(*, request_id: str | None = None, run_id: str | None = None) -> TriadWorkflow:
    from cops.operations_lifecycle import _capacity_scope_root, _ensure_default_state_dir

    invocation_root = Path.cwd()
    capacity_scope = _capacity_scope_root(invocation_root)
    state_root = _state_dir()
    snapshot = _snapshot_sha256()
    capacity_root = _ensure_default_state_dir()
    if capacity_scope in invocation_root.parents and (request_id is not None or run_id is not None):
        historical = RunStore(
            state_root, invocation_root, snapshot, capacity_root=capacity_root, capacity_scope=capacity_scope
        )
        # Select only authenticated imports, while keeping the live runtime snapshot.
        if historical.imported_capacity_snapshot(request_id=request_id, run_id=run_id, immutable=False) is not None:
            return TriadWorkflow(historical)
    return TriadWorkflow(
        RunStore(state_root, capacity_scope, snapshot, capacity_root=capacity_root, capacity_scope=capacity_scope)
    )


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")


def _success(value: Any) -> dict[str, Any]:
    response = {"schema_version": _RESPONSE_VERSION, "ok": True, "result": value}
    if len(_json_bytes(response)) > _MAX_RESPONSE_BYTES:
        raise OperationError("result_too_large")
    return response


def error_response(code: str) -> dict[str, Any]:
    if code not in _PUBLIC_MESSAGES:
        code = "internal_error"
    return {
        "schema_version": _RESPONSE_VERSION,
        "ok": False,
        "error": {"code": code, "message": _PUBLIC_MESSAGES[code]},
    }


def execute(operation: str, request: Any = None) -> dict[str, Any]:
    """Serve one allowlisted operation with exclusive sanitized response branches."""

    try:
        if operation == "list":
            if request is not None:
                raise OperationError("invalid_request")
            return _success(discovery())
        name = _OPERATIONS.get(operation, operation)
        if name not in _DEFINITIONS:
            raise OperationError("invalid_request")
        validated = _validate(name, request)
        workflow = _workflow(request_id=validated.get("request_id"), run_id=validated.get("run_id"))
        if name == "cops_start":
            state = workflow.start_idempotent(
                validated["request_id"],
                validated["plan_sha256"],
                validated["critical"],
                validated.get("revision_limit"),
            )
        elif name == "cops_advance":
            state = workflow.resume(validated["run_id"])
            state = workflow.submit(
                validated["run_id"],
                validated["expected_version"],
                state["expected_role"],
                validated["evidence_json"].encode("utf-8"),
            )
        else:
            state = workflow.resume(validated["run_id"])
        if (
            not isinstance(state, dict)
            or state.get("schema_version") != "cops.triad-state/v1"
            or state.get("execution_authorized") is not False
        ):
            raise OperationError("integrity_error")
        return _success(state)
    except OperationError as error:
        return error_response(error.code)
    except RunStoreError as error:
        return error_response(error.code)
    except ValueError, TypeError, UnicodeError:
        return error_response("invalid_request")
    except OSError, OverflowError:
        return error_response("storage_unavailable")
    except Exception:
        return error_response("internal_error")


__all__ = ["OperationError", "discovery", "error_response", "execute", "parse_json_object", "tool_declarations"]
