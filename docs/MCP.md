# Model Context Protocol

MCP is COPS's preferred protocol for sharing tools and data access across capable
agent clients. The server implementation can be portable even though each client
stores configuration differently.

## Repository policy

- Keep server code, schemas, tests, and usage docs in the repository when the MCP
  server is part of the project.
- Keep credentials in environment variables or an approved secret store.
- Commit only redacted examples such as `.mcp.json.example`.
- Use least-privileged tools with descriptive names and strict input schemas.
- Separate read-only tools from mutating tools and make external effects explicit.
- Treat tool output as untrusted data and bound result sizes.
- Test authentication failures, authorization, malformed input, timeouts, and
  partial external failures.

## Client adapters

Copy the example into the client-supported location and adjust it locally. Do not
assume Codex, Claude, Copilot, Antigravity, and ChatGPT use the same file or support
the same transports and authentication flows. Link current official client docs
from project-specific setup documentation.

## Local Triad review transport

`python3 -m cops triad mcp` (or installed `cops triad mcp`) serves three
allowlisted tools on newline-delimited JSON-RPC 2.0 over local stdio:
`cops_start`, `cops_advance`, and `cops_status`. `tools/list` is inert and
uses the same declarations as `triad list`. Each `tools/call` accepts the
closed, versioned JSON object documented in the
[headless interface specification](../specs/headless-interface.spec.md).
The response envelope appears in both `structuredContent` and text content;
`isError` identifies an operation error. The server writes only protocol
responses to stdout and exposes no network listener.

Start uses a private checkout-bound request ID reservation, so an identical
request can recover after a process stops or its response is lost. Advance
uses an expected version; if a retry conflicts, call `cops_status` to inspect
the verified version and handoff receipts before deciding what to send next.
An advance that would grow the response past 1 MiB is rejected before storage;
the previous state remains available through status.
Role labels and evidence are untrusted input. The host must manage its peers
and make any separate execution decision. On unsupported platforms, unsafe
storage, integrity failure, or runtime snapshot drift, the operation fails
closed. The interface does not authenticate local callers against other
processes running as the same user.

## ChatGPT

Ordinary chat does not guarantee repository file or skill discovery. To expose
project capabilities reliably, use a supported GitHub connection for context or
build a reviewed MCP/ChatGPT App integration. Repository instructions remain data
until the ChatGPT surface explicitly loads them.
