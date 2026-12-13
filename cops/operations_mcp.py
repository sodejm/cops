"""Bounded local stdio MCP adapter for the shared offline operations service."""

from __future__ import annotations

import json
import sys
from typing import Any

from cops.operations import OperationError, execute, parse_json_object, tool_declarations

_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
_MAX_MESSAGE_BYTES = 524288
_MAX_REPLY_BYTES = 4194304
_TOOL_NAMES = frozenset(("cops_start", "cops_advance", "cops_status", "cops_cancel", "cops_recover", "cops_resume"))


def _error(identifier: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message}}


def _reply(message: Any) -> dict[str, Any] | None:
    identifier = message.get("id") if isinstance(message, dict) else None
    if (
        not isinstance(message, dict)
        or message.get("jsonrpc") != "2.0"
        or not isinstance(message.get("method"), str)
        or ("id" in message and (type(identifier) not in (str, int) and identifier is not None))
        or (type(identifier) is str and len(identifier) > 128)
        or (type(identifier) is int and not -(2**53 - 1) <= identifier <= 2**53 - 1)
    ):
        return _error(None, -32600, "Invalid request")
    method = message["method"]
    if method == "notifications/initialized":
        return None
    if "id" not in message:
        return None
    params = message.get("params", {})
    if not isinstance(params, dict):
        return _error(identifier, -32602, "Invalid params")
    if method == "initialize":
        version = params.get("protocolVersion")
        result = {
            "protocolVersion": version if version in _VERSIONS else _VERSIONS[0],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "cops-operations", "version": "1"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": tool_declarations()}
    elif method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments")
        if (
            set(params) != {"name", "arguments"}
            or not isinstance(name, str)
            or name not in _TOOL_NAMES
            or not isinstance(arguments, dict)
        ):
            return _error(identifier, -32602, "Unknown tool or invalid arguments")
        envelope = execute(name, arguments)
        text = json.dumps(envelope, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        result = {
            "structuredContent": envelope,
            "content": [{"type": "text", "text": text}],
            "isError": not envelope["ok"],
        }
    else:
        return _error(identifier, -32601, "Method not found")
    return {"jsonrpc": "2.0", "id": identifier, "result": result}


def _write(message: dict[str, Any]) -> None:
    raw = json.dumps(message, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")
    if len(raw) > _MAX_REPLY_BYTES:
        raw = json.dumps(_error(message.get("id"), -32603, "Response limit exceeded"), separators=(",", ":")).encode(
            "ascii"
        )
    sys.stdout.buffer.write(raw + b"\n")
    sys.stdout.buffer.flush()


def main() -> int:
    source = sys.stdin.buffer
    while True:
        raw = source.readline(_MAX_MESSAGE_BYTES + 2)
        if not raw:
            return 0
        if len(raw) > _MAX_MESSAGE_BYTES + 1 or (not raw.endswith(b"\n") and len(raw) > _MAX_MESSAGE_BYTES):
            while raw and not raw.endswith(b"\n"):
                raw = source.readline(_MAX_MESSAGE_BYTES + 2)
            _write(_error(None, -32700, "Parse error"))
            continue
        try:
            message = parse_json_object(raw)
        except OperationError:
            _write(_error(None, -32700, "Parse error"))
            continue
        try:
            response = _reply(message)
        except Exception:
            response = _error(message.get("id"), -32603, "Internal error")
        if response is not None:
            _write(response)


__all__ = ["main"]
