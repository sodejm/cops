# Local headless Triad interface (#334)

## Scope and authority

This offline interface exposes the merged `RunStore` and `TriadWorkflow` through
JSON CLI and local stdio MCP. It records review evidence; it does not run plans,
launch peers, select models, authenticate role labels, approve actions, or grant
execution authority. The host owns the conversation and peer lifecycle. Every
returned `cops.triad-state/v1` has `execution_authorized: false`.

## Shared operations

`python -m cops triad list|start|advance|status|mcp` and the installed `cops`
executable use one allowlisted operation service. `list` and MCP `tools/list`
describe the same three tools, `cops_start`, `cops_advance`, and `cops_status`.
Discovery includes input schemas, ownership, effects, limits, retry semantics,
and references to the Triad workflow and run-store specifications. Discovery
does not create a state directory or a run.

CLI `start`, `advance`, and `status` each read exactly one bounded UTF-8 JSON
object from stdin and emit exactly one JSON line to stdout. `list` takes no
request. The successful response is
`{"schema_version":"cops.triad-response/v1","ok":true,"result":...}`.
For stateful operations `result` is a verified `cops.triad-state/v1`; for `list`
it is the discovery document. Failure uses `ok:false` and a closed `error`
object with stable `code` and bounded, sanitized `message`. The branches are
exclusive. Diagnostics never reveal paths, evidence, exceptions, or secrets.

The request schemas are closed, versioned JSON objects:

| Operation | Required fields | Optional fields |
| --- | --- | --- |
| `start` / `cops_start` | `schema_version: "cops.triad-start-request/v1"`, `request_id`, `plan_sha256`, `critical` | `revision_limit` |
| `advance` / `cops_advance` | `schema_version: "cops.triad-advance-request/v1"`, `run_id`, `expected_version`, `evidence_json` | none |
| `status` / `cops_status` | `schema_version: "cops.triad-status-request/v1"`, `run_id` | none |

`request_id` is a nonsecret opaque ASCII token of 1–128 characters, beginning
with a letter or digit and continuing with letters, digits, `.`, `_`, `:`, or
`-`. The plan digest is exactly 64 lowercase hexadecimal characters. `critical`
is a boolean. A critical review defaults to two revisions and permits zero
through three; a normal review has no revisions. A caller cannot provide a run
ID at start. The server generates an unpredictable 32-character lowercase hex
ID and freezes the normalized policy. The request ID is reserved privately
under the physical checkout binding. An identical retry recovers the original
verified review, even after response loss. Reuse with different normalized
inputs returns a conflict. Initialization, policy, and reservation are one
recoverable logical operation: a crash must not make a version-zero review
visible as a successful start.

`advance` accepts the original `evidence_json` string. Its UTF-8 encoding is
stored exactly, subject to the existing 65,536-byte limit. The closed
`cops.triad-result/v1` evidence binds run, plan, predecessor, role, revision,
and handoff ID. The service derives the expected role from verified state;
caller role claims have no authority. `expected_version` is a nonnegative
integer used for compare-and-swap. Exactly one concurrent submission at a
version may commit. A stale retry conflicts; `status` then supplies the
accepted version, current role, predecessor, objection history, escalation
reason, and handoff receipts so the host can reconcile a lost response.
Before an advance commits, the workflow projects its complete response and
rejects evidence that would make the state exceed the 1 MiB response limit.
The previous verified state remains available through `status` after rejection.

`status` performs verified replay without advancing the review. A normal
primary result completes. A critical review orders primary, skeptic, auditor,
then bounded revisions when a material objection remains. Exhausted revisions
or an authorization expansion request escalate. Completion and escalation
remain evidence states, never execution grants.

## Storage and transport boundaries

The host process, rather than the request, selects a physical working
directory. Its absolute symlink-free directory is the checkout binding. The
state root is the private `cops-triad` child of the existing absolute
`XDG_STATE_HOME` (or the platform's local user-state directory when unset).
The runtime snapshot is a deterministic SHA-256 over the installed or source
Triad service, transport, workflow, store, and storage-security helper bytes.
Reopening with a different checkout identity,
snapshot, unsafe storage, incompatible history, or tampered evidence fails
closed. The API accepts no storage path, command, destination, executable plan,
credential, signing material, or authorization claim.

`triad mcp` speaks newline-delimited JSON-RPC 2.0 on local stdio. It supports
MCP `initialize`, `notifications/initialized`, `ping`, `tools/list`, and
`tools/call` for the three declared tools. `tools/call` arguments are the same
closed request objects as CLI. Its result includes the response envelope in
`structuredContent` and as JSON text content, with `isError` for operation
errors. stdout contains protocol messages only; stderr may contain bounded
diagnostics. Messages and results are bounded. There is no network listener or
remote transport.

## Draft #370 reconciliation

| Disposition | Components and reason |
| --- | --- |
| Reuse | The closed JSON and bounded-input patterns in `cops/operations/contracts.py`, operation declaration fields in `catalog/operations.json`, and real stdio vectors in `tests/test_cops_mcp.py` and `specs/features/headless_agent_interface.feature` inform the narrower Triad contract. The offline-only checks in `tests/test_headless_operations.py` remain useful scenarios. This slice implements its own three declared operations and acceptance tests. |
| Replace | `cops/operations/runs.py`, `runtime.py`, `service.py`, and `cops/mcp/server.py` contain a parallel run lifecycle and transport. The merged `cops/orchestration_store.py` and `cops/triad_workflow.py` own Triad state, policy, replay, and authority boundaries; the new shared Triad service and stdio adapter expose them without copying that runtime. |
| Defer | `catalog/features.json`, the plugin `org.cops/operations.json` manifests, `cops/operations/inventory.py`, `delegation.py`, and `bundle.py` cover package-wide operation mapping, broader lifecycle/delegation, and standalone export. Those remain separate #334 work; this PR supplies only Triad discovery and review. |
| Exclude | The older lab-style exported runtime, worker-backed dispatch, caller-controlled authority, and `requirements-mcp.txt` / `pyproject.toml` MCP SDK addition would expand this slice's execution or dependency surface. The local transport uses the standard library and never grants execution authority. |

Draft PR #370 remains untouched. Issue #334 stays open for its broader
acceptance work. Synthetic fixtures, wheel installation, hosted checks, native
host qualification, and independent human review are separate evidence types.
