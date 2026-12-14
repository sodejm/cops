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


def _reply(message: Any, *, headless: bool = False) -> dict[str, Any] | None:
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
        if headless:
            from cops.headless_operations import tool_declarations as headless_tool_declarations

            result = {"tools": headless_tool_declarations()}
        else:
            result = {"tools": tool_declarations()}
    elif method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments")
        if headless:
            from cops.headless_operations import declarations, invoke_operation, tool_name

            identifiers = {tool_name(item["operation_id"]): item["operation_id"] for item in declarations()}
            known_tool = isinstance(name, str) and name in identifiers
        else:
            known_tool = isinstance(name, str) and name in _TOOL_NAMES
        if set(params) != {"name", "arguments"} or not known_tool or not isinstance(arguments, dict):
            return _error(identifier, -32602, "Unknown tool or invalid arguments")
        if headless:
            envelope = invoke_operation(identifiers[name], arguments)
            is_error = envelope["status"] in {"needs_input", "blocked", "failed"}
        else:
            envelope = execute(name, arguments)
            is_error = not envelope["ok"]
        text = json.dumps(envelope, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        result = {
            "structuredContent": envelope,
            "content": [{"type": "text", "text": text}],
            "isError": is_error,
        }
    else:
        return _error(identifier, -32601, "Method not found")
    return {"jsonrpc": "2.0", "id": identifier, "result": result}


def _write(message: dict[str, Any], *, max_bytes: int = _MAX_REPLY_BYTES) -> None:
    raw = json.dumps(message, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")
    if len(raw) > max_bytes:
        raw = json.dumps(_error(message.get("id"), -32603, "Response limit exceeded"), separators=(",", ":")).encode(
            "ascii"
        )
    sys.stdout.buffer.write(raw + b"\n")
    sys.stdout.buffer.flush()


def main(*, headless: bool = False) -> int:
    if headless:
        from cops.headless_operations import MAX_BYTES as message_limit
        from cops.headless_operations import OperationError as ParseError
        from cops.headless_operations import decode_json_object as parse_message

        # The operation envelope appears once as structured JSON and once as
        # escaped JSON text. Escaping can double its size; allow the bounded
        # wrapper and a maximal request identifier on top of 3 * MAX_BYTES.
        reply_limit = 3 * message_limit + 4096
    else:
        message_limit = _MAX_MESSAGE_BYTES
        ParseError = OperationError
        parse_message = parse_json_object
        reply_limit = _MAX_REPLY_BYTES
    source = sys.stdin.buffer
    while True:
        raw = source.readline(message_limit + 1)
        if not raw:
            return 0
        terminated = raw.endswith(b"\n")
        payload = raw[:-1] if terminated else raw
        if len(payload) > message_limit:
            # No bounded resynchronization point exists inside an attacker-controlled frame.
            _write(_error(None, -32700, "Parse error"), max_bytes=reply_limit)
            return 0
        try:
            message = parse_message(payload)
        except ParseError:
            _write(_error(None, -32700, "Parse error"), max_bytes=reply_limit)
            continue
        try:
            response = _reply(message, headless=headless)
        except Exception:
            response = _error(message.get("id"), -32603, "Internal error")
        if response is not None:
            _write(response, max_bytes=reply_limit)


__all__ = ["main"]
