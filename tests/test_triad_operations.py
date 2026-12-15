"""Input and protocol boundaries for the shared offline Triad adapters."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from cops import triad_operations
from cops.orchestration_store import RunIdempotencyExpired
from cops.triad_operations import (
    OperationError,
    _snapshot_sha256,
    discovery,
    execute,
    parse_json_object,
    tool_declarations,
)

SOURCE = Path(__file__).resolve().parents[1]


def test_runtime_snapshot_includes_storage_security_helper(monkeypatch: pytest.MonkeyPatch) -> None:
    original = Path.read_bytes
    before = _snapshot_sha256()

    def changed_helper(path: Path) -> bytes:
        content = original(path)
        if path.name == "filesystem.py" and path.parent.name == "evidence":
            return content + b"\n# changed storage boundary\n"
        return content

    monkeypatch.setattr(Path, "read_bytes", changed_helper)
    assert _snapshot_sha256() != before


def _operator(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    checkout = tmp_path / "checkout"
    state = tmp_path / "state"
    checkout.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    return checkout, state, {**os.environ, "XDG_STATE_HOME": str(state), "PYTHONPATH": str(SOURCE)}


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"[]",
        b"{} {}",
        b'{"key":1,"key":2}',
        b'{"nested":{"key":1,"key":2}}',
        b'{"value":NaN}',
        b'{"value":1e999}',
        b"\xff",
        b"{",
    ],
)
def test_parser_rejects_noncanonical_or_unbounded_json(raw: bytes) -> None:
    with pytest.raises(OperationError) as error:
        parse_json_object(raw)
    assert error.value.code == "invalid_request"


def test_discovery_and_mcp_declarations_share_closed_schemas(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    checkout, state, _env = _operator(tmp_path)
    monkeypatch.chdir(checkout)
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    listed = discovery()
    tools = tool_declarations()
    assert {tool["name"] for tool in tools} == set(listed)
    for tool in tools:
        assert tool["inputSchema"] == listed[tool["name"]]["input_schema"]
        assert tool["inputSchema"]["additionalProperties"] is False
    assert list(state.iterdir()) == []


def test_public_start_preserves_sanitized_idempotency_expired(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    checkout, state, _env = _operator(tmp_path)
    monkeypatch.chdir(checkout)
    monkeypatch.setenv("XDG_STATE_HOME", str(state))

    class ExpiredWorkflow:
        def start_idempotent(self, *_args: object, **_kwargs: object) -> dict:
            raise RunIdempotencyExpired("private retired-run tombstone detail")

    monkeypatch.setattr(triad_operations, "_workflow", lambda **_selectors: ExpiredWorkflow())
    response = execute(
        "cops_start",
        {
            "schema_version": "cops.triad-start-request/v1",
            "request_id": "retired-request",
            "plan_sha256": "a" * 64,
            "critical": False,
        },
    )

    assert response == {
        "schema_version": "cops.triad-response/v1",
        "ok": False,
        "error": {
            "code": "idempotency_expired",
            "message": "The idempotency key belongs to a retired run.",
        },
    }
    assert "private retired-run tombstone detail" not in json.dumps(response)


@pytest.mark.parametrize(
    "payload",
    [
        b'{"schema_version":"cops.triad-start-request/v1","request_id":"x","request_id":"y","plan_sha256":"'
        + b"a" * 64
        + b'","critical":false}',
        b'{"schema_version":"cops.triad-start-request/v1","request_id":"x","plan_sha256":"'
        + b"a" * 64
        + b'","critical":false,"revision_limit":null}',
        b'{"schema_version":"cops.triad-start-request/v1","request_id":"x","plan_sha256":"'
        + b"a" * 64
        + b'","critical":false,"revision_limit":true}',
        b'{"schema_version":"cops.triad-start-request/v1","request_id":"x","plan_sha256":"'
        + b"a" * 64
        + b'","critical":false,"command":"echo forbidden"}',
        b'{"schema_version":"cops.triad-start-request/v1","request_id":"x","plan_sha256":"'
        + b"a" * 64
        + b'","critical":NaN}',
        b"{} {}",
        b"\xff",
    ],
)
def test_cli_rejects_invalid_requests_without_storage(tmp_path: Path, payload: bytes) -> None:
    checkout, state, env = _operator(tmp_path)
    completed = subprocess.run(
        [sys.executable, "-m", "cops", "triad", "start"],
        input=payload,
        capture_output=True,
        cwd=checkout,
        env=env,
        timeout=20,
        check=False,
    )
    assert completed.returncode == 1
    assert completed.stderr == b""
    assert len(completed.stdout.splitlines()) == 1
    response = json.loads(completed.stdout)
    assert response == {
        "schema_version": "cops.triad-response/v1",
        "ok": False,
        "error": {"code": "invalid_request", "message": "The request does not match the closed Triad schema."},
    }
    assert list(state.iterdir()) == []


def test_mcp_framing_and_error_isolation(tmp_path: Path) -> None:
    checkout, state, env = _operator(tmp_path)
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "cops_start", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 5, "method": "unknown"},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": [], "arguments": {}}},
    ]
    raw = b"\n".join(json.dumps(message).encode("utf-8") for message in messages)
    raw += b'\n{"jsonrpc":"2.0","id":7,"id":8,"method":"ping"}\n\xff\n'
    completed = subprocess.run(
        [sys.executable, "-m", "cops", "triad", "mcp"],
        input=raw,
        capture_output=True,
        cwd=checkout,
        env=env,
        timeout=20,
        check=False,
    )
    assert completed.returncode == 0
    assert completed.stderr == b""
    responses = [json.loads(line) for line in completed.stdout.splitlines()]
    assert [response["id"] for response in responses] == [1, 2, 3, 4, 5, 6, None, None]
    assert responses[0]["result"]["protocolVersion"] == "2025-11-25"
    assert responses[1]["result"] == {}
    assert {tool["name"] for tool in responses[2]["result"]["tools"]} == {"cops_start", "cops_advance", "cops_status"}
    call = responses[3]["result"]
    assert call["isError"] is True
    assert call["structuredContent"]["error"]["code"] == "invalid_request"
    assert json.loads(call["content"][0]["text"]) == call["structuredContent"]
    assert [response["error"]["code"] for response in responses[4:]] == [-32601, -32602, -32700, -32700]
    assert list(state.iterdir()) == []
