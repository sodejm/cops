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

## General operations transport

`python3 -m cops operations mcp` (or installed `cops operations mcp`)
serves the packaged Detection Quality and Security Logging Advisor reviews over
newline-delimited JSON-RPC 2.0 on local stdio. `tools/list` is inert and declares
`cops_start`, `cops_advance`, `cops_status`, `cops_cancel`, `cops_recover`, and
`cops_resume` from the same allowlist as `operations list`. Each call uses the
closed, versioned request in the
[headless interface contract](../specs/headless-interface.spec.md); the
shared response contains a verified state or a sanitized error. The server has
no network listener and stdout carries protocol responses.

Start binds a request ID to the original request and packaged inputs; an identical
retry returns the same run and a changed request conflicts. Status verifies the
saved state without evaluating and resolves a lost response. Advance evaluates
the next suite; resume evaluates outstanding suites in order. After a version
conflict, inspect status before retrying. Recover reclaims an abandoned claim
without evaluation, while an active evaluator retains its claim. Cancel can
commit during evaluation; late results cannot override cancellation. Completed
and cancelled runs are terminal. The checkout-bound private store and this
lifecycle are separate from the Triad and Copilot interfaces. The synthetic
receipts do not authorize execution or qualify live detections.

The Logging Advisor operation reviews two packaged synthetic repository contexts.
Its state lists unfinished stages in `outstanding_stages`, with a reason for
each. Cancellation during evaluation marks the active stage
`cancelled_during_evaluation` and later stages
`not_started_due_to_cancellation`. The operation drafts recommendations for
analyst review; it does not inspect a live repository or apply a configuration.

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

## Checking harness configuration

Run `make check-harnesses` before changing an operator or server adapter.
The check compares each managed launch, environment and permission list
against the reviewed projection in `scripts/agent/check_harnesses.py`.
The root COPS operator uses its own bounded tool list. The separate
Squad state service manages contributor coordination only. A Squad wildcard
does not grant COPS tools. Review trust prompts separately in each host.
Preparing a project with `cops harness sync` installs skills only.
