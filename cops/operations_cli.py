"""Single-request JSON CLI adapter for the shared offline operations service."""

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


__all__ = ["main"]
