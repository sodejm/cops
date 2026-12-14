"""Focused process-boundary regression tests for local stdio MCP surfaces."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace

import pytest

from cops import operations_mcp, triad_mcp
from cops.headless_operations import MAX_BYTES as HEADLESS_MESSAGE_BYTES

ROOT = Path(__file__).resolve().parents[1]
PARSE_ERROR = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}


def assert_oversized_unterminated_frame_stops(command: tuple[str, ...], message_limit: int) -> None:
    """Exercise the public process boundary while deliberately retaining the input pipe."""
    process = subprocess.Popen(
        [sys.executable, "-B", "-m", "cops", *command],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=ROOT,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    try:
        assert process.stdin is not None
        process.stdin.write(b"x" * (message_limit + 1))
        process.stdin.flush()

        assert process.wait(timeout=5) == 0
        assert process.stdout is not None and process.stderr is not None
        assert json.loads(process.stdout.read()) == PARSE_ERROR
        assert process.stderr.read() == b""
    finally:
        if process.poll() is None:
            process.kill()
        with suppress(BrokenPipeError):
            if process.stdin is not None:
                process.stdin.close()
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()
        process.wait(timeout=5)


@pytest.mark.parametrize(
    ("command", "message_limit"),
    [
        (("operations", "mcp"), 512 * 1024),
        (("triad", "mcp"), 512 * 1024),
        (("tools", "mcp"), HEADLESS_MESSAGE_BYTES),
    ],
    ids=("operations", "triad", "headless-tools"),
)
def test_oversized_unterminated_frame_stops_without_waiting_for_eof(
    command: tuple[str, ...], message_limit: int
) -> None:
    assert_oversized_unterminated_frame_stops(command, message_limit)


@pytest.mark.parametrize(
    ("command", "message_limit"),
    [
        (("operations", "mcp"), 512 * 1024),
        (("triad", "mcp"), 512 * 1024),
        (("tools", "mcp"), HEADLESS_MESSAGE_BYTES),
    ],
    ids=("operations", "triad", "headless-tools"),
)
def test_exact_maximum_newline_terminated_frame_is_accepted(command: tuple[str, ...], message_limit: int) -> None:
    prefix = b'{"jsonrpc":"2.0","id":1,"method":"ping","padding":"'
    suffix = b'"}'
    payload = prefix + (b"x" * (message_limit - len(prefix) - len(suffix))) + suffix
    assert len(payload) == message_limit

    completed = subprocess.run(
        [sys.executable, "-B", "-m", "cops", *command],
        input=payload + b"\n",
        capture_output=True,
        cwd=ROOT,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        timeout=10,
        check=False,
    )

    assert completed.returncode == 0
    assert json.loads(completed.stdout) == {"jsonrpc": "2.0", "id": 1, "result": {}}
    assert completed.stderr == b""


@pytest.mark.parametrize("surface", ("operations", "triad", "headless-tools"))
def test_final_encoded_jsonrpc_reply_is_limited(monkeypatch: pytest.MonkeyPatch, surface: str) -> None:
    output = SimpleNamespace(buffer=io.BytesIO())
    message = {"jsonrpc": "2.0", "id": 399, "result": {}}
    if surface == "triad":
        limit = triad_mcp._MAX_REPLY_BYTES
        message["result"] = {"data": "x" * limit}
        monkeypatch.setattr(triad_mcp, "sys", SimpleNamespace(stdout=output))
        triad_mcp._write(message)
    else:
        limit = operations_mcp._MAX_REPLY_BYTES if surface == "operations" else 3 * HEADLESS_MESSAGE_BYTES + 4096
        message["result"] = {"data": "x" * limit}
        monkeypatch.setattr(operations_mcp, "sys", SimpleNamespace(stdout=output))
        operations_mcp._write(message, max_bytes=limit)

    encoded = output.buffer.getvalue()
    assert len(encoded.removesuffix(b"\n")) <= limit
    assert json.loads(encoded) == {
        "jsonrpc": "2.0",
        "id": 399,
        "error": {"code": -32603, "message": "Response limit exceeded"},
    }
