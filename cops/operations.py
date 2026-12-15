"""Closed, offline operation service shared by JSON CLI and stdio MCP."""

from __future__ import annotations

import copy
import json
import math
import os
import re
import sys
from pathlib import Path
from typing import Any

from cops.orchestration_store import RunStoreError

_RESPONSE_VERSION = "cops.operations-response/v1"
_MAX_REQUEST_BYTES = 524288
_MAX_RESPONSE_BYTES = 1048576
_MAX_JSON_DEPTH = 16
_MAX_JSON_ITEMS = 4096
_REQUEST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_RUN_ID = re.compile(r"[0-9a-f]{32}\Z")
_OPERATIONS = ("detection-quality-review", "logging-recommendations")

_PUBLIC_MESSAGES = {
    "invalid_request": "The request does not match the closed operations schema.",
    "unsupported_request": "The request does not select a supported bundled offline review.",
    "conflict": "The run changed or the request ID is already bound.",
    "idempotency_expired": "The idempotency key belongs to a retired run.",
    "not_found": "The run was not found.",
    "integrity_error": "The saved run failed integrity checks.",
    "storage_unavailable": "Private run storage is unavailable.",
    "evaluation_failed": "The bundled offline evaluation could not be completed.",
    "budget_exhausted": "The durable specialist claim budget is exhausted.",
    "result_too_large": "The verified result exceeds the response limit.",
    "internal_error": "The operation could not be completed.",
}


def _schema(action: str, properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    version = f"cops.operations-{action}-request/v1"
    return {
        "type": "object",
        "properties": {"schema_version": {"type": "string", "const": version}, **properties},
        "required": ["schema_version", *required],
        "additionalProperties": False,
    }


_RUN_ID_SCHEMA = {"type": "string", "pattern": r"^[0-9a-f]{32}$"}
_VERSION_SCHEMA = {"type": "integer", "minimum": 0}
_REFERENCES = [
    "specs/headless-interface.spec.md",
    "specs/features/detection_quality_headless.feature",
    "docs/detection-quality-pilot.md",
    "docs/session-plans/issue-363-coordinator-recovery.json",
]


def _definition(
    action: str, description: str, properties: dict[str, Any], required: list[str], effects: list[str], retry: str
) -> dict[str, Any]:
    return {
        "description": description,
        "input_schema": _schema(action, properties, required),
        "owner": "host",
        "effects": effects,
        "limits": {
            "execution_authorized": False,
            "request_bytes": _MAX_REQUEST_BYTES,
            "response_bytes": _MAX_RESPONSE_BYTES,
            "offline": True,
        },
        "retry": retry,
        "feature_reference": _REFERENCES,
    }


_DEFINITIONS: dict[str, dict[str, Any]] = {
    "cops_start": _definition(
        "start",
        "Admit or recover a supported packaged offline review.",
        {
            "operation": {"type": "string", "enum": list(_OPERATIONS)},
            "request_id": {
                "type": "string",
                "pattern": r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
                "minLength": 1,
                "maxLength": 128,
            },
            "request_text": {"type": "string", "minLength": 1, "maxLength": 600},
        },
        ["operation", "request_id", "request_text"],
        ["Reserve one private checkout-bound run with fixed local inputs."],
        "An identical request ID and exact request recover one verified run; changed inputs conflict.",
    ),
    "cops_advance": _definition(
        "advance",
        "Claim and evaluate the next outstanding packaged suite.",
        {"run_id": _RUN_ID_SCHEMA, "expected_version": _VERSION_SCHEMA},
        ["run_id", "expected_version"],
        ["Record one verified local fixture evaluation receipt."],
        "A stale version conflicts; read status to reconcile the accepted receipt.",
    ),
    "cops_status": _definition(
        "status",
        "Replay and verify the durable offline operation state.",
        {"run_id": _RUN_ID_SCHEMA},
        ["run_id"],
        ["Read private receipts without evaluating fixtures."],
        "Read again after a lost response to recover the latest verified version.",
    ),
    "cops_cancel": _definition(
        "cancel",
        "Cancel a review before terminal completion.",
        {"run_id": _RUN_ID_SCHEMA, "expected_version": _VERSION_SCHEMA},
        ["run_id", "expected_version"],
        ["Record a terminal cancellation that fences a late evaluator."],
        "Use status after a version conflict to determine whether cancellation committed.",
    ),
    "cops_recover": _definition(
        "recover",
        "Reclaim an abandoned evaluation claim without evaluating.",
        {"run_id": _RUN_ID_SCHEMA, "expected_version": _VERSION_SCHEMA},
        ["run_id", "expected_version"],
        ["Release an abandoned private claim while retaining accepted receipts."],
        "An active evaluator remains fenced; use status and retry with its current version.",
    ),
    "cops_resume": _definition(
        "resume",
        "Evaluate only outstanding packaged suites and verify terminal state.",
        {"run_id": _RUN_ID_SCHEMA, "expected_version": _VERSION_SCHEMA},
        ["run_id", "expected_version"],
        ["Continue a private review without repeating accepted suites."],
        "Use status after a lost response, then resume from the verified version.",
    ),
}
_ACTIONS = {name.removeprefix("cops_"): name for name in _DEFINITIONS}


class OperationError(Exception):
    """A request or response failed a public, bounded operation boundary."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def discovery() -> dict[str, dict[str, Any]]:
    """Return static declarations without initializing a run or state directory."""

    return copy.deepcopy(_DEFINITIONS)


def tool_declarations() -> list[dict[str, Any]]:
    """Derive MCP tool schemas from the same allowlist used by CLI discovery."""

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


def _validate(name: str, value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise OperationError("invalid_request")
    action = name.removeprefix("cops_")
    schema = _DEFINITIONS[name]["input_schema"]
    required = set(schema["required"])
    if not required <= set(value) or not set(value) <= set(schema["properties"]):
        raise OperationError("invalid_request")
    if value["schema_version"] != f"cops.operations-{action}-request/v1":
        raise OperationError("invalid_request")
    if name == "cops_start":
        text = value["request_text"]
        if (
            value["operation"] not in _OPERATIONS
            or not isinstance(value["request_id"], str)
            or _REQUEST_ID.fullmatch(value["request_id"]) is None
            or not isinstance(text, str)
            or not text
            or len(text) > 600
        ):
            raise OperationError("invalid_request")
        try:
            text.encode("utf-8", "strict")
        except UnicodeError as error:
            raise OperationError("invalid_request") from error
    else:
        run_id = value["run_id"]
        if not isinstance(run_id, str) or _RUN_ID.fullmatch(run_id) is None:
            raise OperationError("invalid_request")
        if name != "cops_status" and (type(value["expected_version"]) is not int or value["expected_version"] < 0):
            raise OperationError("invalid_request")
    return value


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
    return parent / "cops-operations"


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
    """Serve one allowlisted operation with sanitized success and error branches."""

    try:
        if operation == "list":
            if request is not None:
                raise OperationError("invalid_request")
            return _success(discovery())
        name = _ACTIONS.get(operation, operation)
        if name not in _DEFINITIONS:
            raise OperationError("invalid_request")
        validated = _validate(name, request)
        from cops.operations_lifecycle import (
            OperationsLifecycle,
            OperationsLifecycleError,
            _capacity_scope_root,
            _ensure_default_state_dir,
        )

        capacity_scope = _capacity_scope_root()
        lifecycle = OperationsLifecycle(
            capacity_scope,
            _state_dir(),
            capacity_root=_ensure_default_state_dir(),
            capacity_scope=capacity_scope,
        )
        if name == "cops_start":
            lifecycle = lifecycle._for_imported_checkout(Path.cwd(), request_id=validated["request_id"])
            state = lifecycle.start(validated["operation"], validated["request_id"], validated["request_text"])
        else:
            lifecycle = lifecycle._for_imported_checkout(Path.cwd(), run_id=validated["run_id"])
            if name == "cops_status":
                state = lifecycle.status(validated["run_id"])
            else:
                method = getattr(lifecycle, name.removeprefix("cops_"))
                state = method(validated["run_id"], validated["expected_version"])
        if (
            not isinstance(state, dict)
            or state.get("schema_version") != "cops.operation-state/v1"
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
    except Exception as error:
        from cops.operations_lifecycle import OperationsLifecycleError

        if isinstance(error, OperationsLifecycleError):
            return error_response(error.code)
        return error_response("internal_error")


__all__ = ["OperationError", "discovery", "error_response", "execute", "parse_json_object", "tool_declarations"]
