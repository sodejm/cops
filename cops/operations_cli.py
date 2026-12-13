"""CLI adapters for persistent and stateless offline operations."""

from __future__ import annotations

import json
import sys

from cops.operations import OperationError, error_response, execute, parse_json_object

_MAX_REQUEST_BYTES = 524288


def main(action: str) -> int:
    if action == "mcp":
        from cops.operations_mcp import main as serve_mcp

        return serve_mcp()
    if action == "list":
        reply = execute("list")
    else:
        try:
            raw = sys.stdin.buffer.read(_MAX_REQUEST_BYTES + 1)
            request = parse_json_object(raw)
            reply = execute(action, request)
        except OperationError as error:
            reply = error_response(error.code)
        except OSError:
            reply = error_response("invalid_request")
    sys.stdout.write(json.dumps(reply, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0 if reply["ok"] else 1


def tools_main(action: str, *, operation_id: str | None = None, request: str | None = None) -> int:
    """Serve one inert catalog action or one versioned stateless request."""
    from cops.headless_operations import (
        MAX_BYTES,
        catalog,
        decode_json_object,
        describe,
        encode_json,
        invoke_request,
        validate_catalog,
    )
    from cops.headless_operations import OperationError as HeadlessOperationError
    from cops.headless_operations import error_response as headless_error

    if action == "mcp":
        from cops.operations_mcp import main as serve_mcp

        return serve_mcp(headless=True)
    try:
        if action == "list":
            reply = catalog()
        elif action == "describe":
            if operation_id is None:
                raise HeadlessOperationError("invalid_request")
            reply = describe(operation_id)
        elif action == "validate":
            reply = validate_catalog()
        elif action == "invoke":
            if request != "-":
                raise HeadlessOperationError("invalid_request")
            raw = sys.stdin.buffer.read(MAX_BYTES + 1)
            reply = invoke_request(decode_json_object(raw))
        else:
            raise HeadlessOperationError("invalid_request")
    except HeadlessOperationError as error:
        reply = headless_error(error.code, operation_id=operation_id)
    except OSError:
        reply = headless_error("invalid_request", operation_id=operation_id)
    sys.stdout.write(encode_json(reply) + "\n")
    sys.stdout.flush()
    if isinstance(reply, dict) and reply.get("schema_version") == "cops.operation-result/v1":
        return 2 if reply.get("status") in {"needs_input", "blocked", "failed"} else 0
    return 0


__all__ = ["main", "tools_main"]
