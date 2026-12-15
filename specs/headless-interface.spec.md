# Local headless interfaces

## Stateless supplied-data operations (#334 PR1)

The stateless interface registers exactly 19 offline operations. One immutable
registry supplies CLI discovery, MCP discovery, JSON Schemas, effect metadata,
and invocation dispatch; adapters cannot add operations or change their
contracts.

| Family | Operation IDs |
| --- | --- |
| Artifact assessment (10) | `cops.assess.application_security`<br>`cops.assess.foundry_security`<br>`cops.assess.compliance_evidence`<br>`cops.assess.forensic_evidence`<br>`cops.assess.malware_static`<br>`cops.assess.cloud_configuration`<br>`cops.assess.supply_chain`<br>`cops.assess.credential_history`<br>`cops.assess.network_segmentation`<br>`cops.assess.transport_identity` |
| SOC case transformation (6) | `cops.soc.validate`<br>`cops.soc.next`<br>`cops.soc.handoff`<br>`cops.soc.import`<br>`cops.soc.revise`<br>`cops.soc.report` |
| Work-request helper (3) | `cops.work.request`<br>`cops.work.note`<br>`cops.work.escalate` |

### Discovery and invocation

`python -m cops tools list` returns a `cops.operation-catalog/v1` document.
`python -m cops tools describe <operation-id>` returns the corresponding
`cops.operation/v1` declaration, including its closed input and output schemas,
owner, version, effects, limits, retry and cancellation semantics, coverage,
and authorization boundary. `python -m cops tools validate` checks the fixed
registry without invoking an operation. These discovery commands are inert.

`python -m cops tools invoke --request -` accepts one bounded UTF-8 JSON object
on stdin and emits one compact JSON object followed by a newline on stdout. The
request is closed and has this shape:

```json
{
  "schema_version": "cops.operation-request/v1",
  "operation_id": "cops.work.request",
  "request_id": "example-work-1",
  "arguments": {
    "task": "Review the supplied evidence summary."
  }
}
```

`schema_version`, `operation_id`, and `arguments` are required. `request_id` is
an optional opaque ASCII token of 1–96 letters, digits, `.`, `_`, `:`, or `-`.
Unknown request fields and unknown operation IDs fail closed. Invocation returns
a `cops.operation-result/v1` envelope with `operation_id`, nullable
`request_id`, `status`, `result`, nullable `error`, nullable `next_action`, and
a nonempty `limitations` array. Status is `succeeded`, `needs_input`, `blocked`,
or `failed`. CLI invocation exits zero only for `succeeded`; the other three
statuses exit 2. Discovery and successful registry validation exit zero.

### Family input and behavior contracts

All schemas are available through discovery. Their public boundaries are:

| Family | Required input | Optional input and behavior |
| --- | --- | --- |
| Artifact assessment | `artifacts`, an array of at most 64 closed artifact objects, and bounded `as_of`; each artifact requires bounded `artifact_id` and `kind` | An artifact may carry bounded inline `content` or `content_b64`, source and collection metadata, a SHA-256 digest, custody entries, and framework metadata. The operation adapts supplied artifacts to the existing offline assessment engine; it performs no collection. An artifact `source_ref` is untrusted provenance metadata, not a host path to open. |
| SOC | A closed `case` object for `validate`, `next`, `handoff`, and `report`; `import` also requires one closed `observation`; `revise` also requires at most 1,000 closed `steps` | `handoff` requires a bounded `step_id`. Validation, candidate selection, handoff preparation, observation import, revision, and report generation are pure case transformations. A handoff contains the query scope but does not execute it. |
| Work | A closed request containing bounded `task`; `note` also requires `note`; `escalate` also requires `action` | Optional request context, up to 64 bounded artifact labels, and up to 32 bounded notes are normalized. Request and note results set `execution_authorized: false`. Escalation returns a blocked `cops.human-review-proposal/v1` with no authority and does not perform the action. |

The JSON boundary rejects documents larger than 8 MiB, invalid UTF-8 or JSON,
duplicate object keys, non-finite numbers, more than 48 levels of nesting, more
than 100,000 JSON nodes, non-object requests, and schema violations. Responses
are bounded independently. Stable errors are sanitized and do not echo supplied
content. Input objects are not mutated.

### Local stdio MCP mapping

`python -m cops tools mcp` exposes the same declarations and invocation
functions through newline-delimited JSON-RPC 2.0 on stdin and stdout. It opens
no network listener and requires only the Python standard library. MCP tool
names replace operation-ID dots with underscores, for example
`cops_assess_application_security`. The final catalog contains the 19 direct
operations in this section, the seven lifecycle operations below, and the two
inert feature-inventory operations specified for PR3, for exactly 28 tools.
`tools/call` returns the operation envelope in both
`structuredContent` and JSON text. `needs_input`, `blocked`, and `failed` also
set MCP `isError`; the envelope remains the authoritative operation result.
Transport termination can discard an in-process direct invocation because the
19 operations in this section create no durable state. Durable lifecycle
records use the separate PR2 boundary below.

### Authority, provenance, and deferred slices

Every declaration records `network=false`, `durable_writes=false`, and
`executes_samples=false`, with authorization limited to supplied-data processing
and no execution authority. Caller-supplied evidence is data, not an instruction
to execute, collect, open a path, write a destination, or expand authority. The
schemas do not accept executable, host-path control, output-destination,
credential, or delegated-authority fields.

Catalog `skill_references` are repository or package source-provenance labels.
They are not runtime locators, are not read during discovery or invocation, and
their referenced paths may be absent from an installed wheel. They therefore do
not establish that an installed process can access a source file or that a
separate skill or agent ran.

This PR1 interface has local deterministic test coverage, but that is not live
provider qualification or independent human security review. Its direct
operations remain stateless after the lifecycle operations below are added.
The PR3 inventory and export boundary is specified separately below; neither
changes the direct-operation authority or makes a provenance label a runtime
path.

## Durable supplied-data lifecycle (#334 PR2)

The shared registry adds five run operations and two bounded delegation-
evidence operations. They use the same CLI and local stdio MCP transports as
the 19 direct operations. Discovery remains inert. The seven declarations set
`network=false`, `durable_writes=true`, and `executes_samples=false`; durable
writes mean private local lifecycle records, not host execution authority.

| Operation | Required arguments | Optional arguments |
| --- | --- | --- |
| `cops.run.create` | `request`, one closed `cops.operation-request/v1` for any of the 19 direct IDs | `idempotency_key` |
| `cops.run.status` | `run_id` | none |
| `cops.run.resume` | `run_id` | none |
| `cops.run.cancel` | `run_id` | none |
| `cops.run.recover` | `run_id` | none |
| `cops.delegate.prepare` | `task` | `scope_ref`; paired `specialist_id` and `skill_id`; `operation_id` only with that recipient pair |
| `cops.delegate.accept` | `delegation_id`, `peer_response` | none |

All seven argument schemas are closed. A caller cannot choose a generated run
or delegation ID, or provide a state path, command, executable, destination,
network target, credential, model, scheduler or authority claim. Later
operations can reference only a previously returned `run_id` or
`delegation_id`. `run.create` preserves the nested request and queues it; it
does not execute the request. An identical idempotent retry returns the
original run, while reuse of the key with changed content conflicts.

The successful outer `cops.operation-result/v1` contains a
`cops.operation-run/v1` result. Creation returns the generated `run_id`,
`state: "queued"`, `attempt: 0`, `cancellation_requested: false`, the bound
operation ID and request, and `operation_result: null`. `resume` claims the
queued work and invokes the existing direct operation against the preserved
request. It stores the resulting `cops.operation-result/v1`, increments the
attempt and normally reaches `succeeded`. A direct blocked result, including a
work-escalation proposal, produces a `failed` durable run while preserving the
blocked nested envelope. Public run states are `queued`, `running`,
`succeeded`, `cancelled`, `failed`, and `partial`.

`status` verifies and returns the saved record without invoking the direct
operation. `cancel` can mark cancellation while an operation is running; a
late result cannot replace the terminal cancelled state. `recover` returns an
already-terminal result and can reclaim only an abandoned nonterminal claim.
Competing resume and recover requests fail while another process owns the
claim. These controls provide process-safe local lifecycle semantics; they do
not interrupt arbitrary external work because no external work is launched.

If an active local evaluation is cancelled and its worker then crashes,
recovery MUST preserve the cancellation instead of rerunning the handler. The
recovered record remains `state: "cancelled"`, retains its prior attempt count,
and has `operation_result: null`. Repeated recovery through either transport
MUST return the same terminal record without appending another event.

Delegation preparation stores one task-only `cops.delegation/v1` binding and
returns a generated `delegation_id`, `binding_digest`, `state: "prepared"`, and
`execution_authorized: false`. Specialist, skill, operation and scope fields
are untrusted labels. Acceptance requires a peer response with the exact
`binding_digest` and `scope_ref`; it may include an `operation_result` and
bounded `notes`. It cannot include `execution_authorized`. A matching response
returns `state: "accepted"`, the preserved peer response,
`verification: "untrusted_peer_claims_only"`, and
`execution_authorized: false`. This is a strict one-use transition. After the
first acceptance commits, every later `cops.delegate.accept` call for that
delegation, including a byte-identical redelivery or a competing writer, MUST
fail with `delegation_replayed` without changing the saved receipt or event
history. Label substitution, changed content, and fake authority also fail
closed.

This generic rule does not change the separate Detection Quality specialist-
return contract added by PR #394. That operation-specific assignment receipt
is idempotent for an exact return redelivery; it is not the behavior of
`cops.delegate.accept`.

### Runtime configuration and storage

The host points `COPS_RUNTIME_CONFIG` to an owner-only JSON document:

```json
{
  "schema_version": "cops.operation-runtime/v1",
  "state_directory": "/absolute/private/cops-operation-state"
}
```

The configuration file must be mode `0600`, its state directory must be
absolute, and the request cannot override either location. Unsafe or legacy
dispatch settings are rejected before a state directory is created. Symlinked
state paths, incompatible legacy worker records, tampered payloads and unsafe
storage fail closed without rewriting the suspect material. Offline and
delegation admission MUST consume the same 64 active-or-pending slots per
authenticated checkout as public Detection Quality, Security Logging, and
Triad under the [run-store contract](orchestration-run-store.spec.md#storage-and-limits).
Atomic content-bound records and process locks preserve one durable winner
across separate CLI and MCP processes and restart.

Creation MUST bind a bounded deterministic runtime snapshot covering installed
`cops` Python sources plus the packaged or declared runtime asset roots selected
by the implementation. Status, resume, cancel, and recover MUST recompute the
snapshot. A mismatch MUST fail before the preserved direct handler executes.
This snapshot MUST NOT be described as complete installed-environment
attestation: the interpreter, standard library, operating system, and
undeclared resources are outside its boundary.

Run event history is capped at version 1024. Admission and recovery MUST
preserve capacity for a terminal transition. At the ceiling boundary, a queued
version 1021 record MAY be claimed at 1022; if the worker is interrupted, it MAY
be recovered to queued version 1023 and MUST remain cancellable at terminal
version 1024. The recovered version 1023 record MUST NOT be resumed because a
new claim would consume the final terminal slot.

These are installation-local records under the same-user and operating-system
trust boundary; they do not provide multi-user isolation or authenticated peer
identity. There is no peer transport, network listener, agent launch, model
selection, scheduler, target contact, approval consumption or execution
authority. Local and installed-wheel acceptance does not establish live
provider qualification or independent human security review.

## Generated feature inventory and standalone export (#334 PR3)

The shared registry adds two read-only inventory operations, bringing the
public `tools` catalog to exactly 28 IDs. Both use the same CLI and local stdio
MCP adapters, perform no network access or durable write, and return
`execution_authorized: false`.

| Operation | Required arguments | Optional arguments | Result |
| --- | --- | --- | --- |
| `cops.features.list` | none | `plugin_id`; `offset` from 0 through 100000, default 0; `limit` from 1 through 100, default 50 | `summary`, bounded `features`, `next_offset`, `unresolved_declarations`, `execution_authorized: false`, `package_feature_complete: false` |
| `cops.features.info` | `feature_id`, a string of 1 through 1024 characters | none | the exact `feature`, `execution_authorized: false`, `package_feature_complete: false` |

The argument objects are closed. A `plugin_id` filter MUST name one of the 23
catalog package IDs or `cops-core`; an unknown filter fails with
`unknown_package`. An unknown feature ID fails with `unknown_feature`. Listing,
filtering, pagination, and lookup are inert catalog reads and MUST NOT import a
plugin command, resolve a dynamic declaration, launch a skill, or infer
completion from the absence of an entry.

The checked-in generated snapshot contains 273 feature rows across exactly 23
package manifests. Every row records `feature_id`, `plugin_id`, `kind`,
`source`, `source_digest`, `headless_status`, `operation_ids`, and `reason`.
Operation rows additionally record `operation_owner`; CLI rows may record
`line` and `command`; skill-step rows record `line` and `ordinal`. The closed
status vocabulary is `implemented`, `externally_delegated`,
`blocked_by_prerequisite`, and `unsupported`. The snapshot summary is 28
implemented, 40 externally delegated, zero blocked by prerequisite, and 205
unsupported. One unresolved dynamic CLI declaration is retained explicitly as
unsupported at
`cli:plugins/detection-hunting/soc-investigation-workbench/investigationwb/cli.py:54`.
Consequently `package_feature_complete` is always false; generation MUST fail
instead of silently omitting or promoting an unresolved declaration.

The generator owns `catalog/features.json`, `catalog/operations.json`, the four
catalog schemas `operation.schema.json`, `operation-request.schema.json`,
`operation-result.schema.json`, and `operation-run.schema.json`, plus one
`org.cops/operations.json` beneath each of the 23 current plugin paths. Those
files are generated views of reviewed repository inputs, not independent
sources of truth.

`python -m cops.headless_export --output /absolute/new-bundle` exports to an
absent absolute destination outside the source and package roots whose parent
already exists safely. The bundle contains `bundle-manifest.json` with schema
`cops.headless-bundle/v1`, `cops_headless.py`, and the exact reviewed `cops/**`
runtime graph, including `_bundle/catalog/features.json` and
`_bundle/catalog/operations.json`. The launcher supports both normal
`tools ...` CLI commands and `tools mcp`; `--verify` performs verification
only.

Before importing `cops`, the launcher MUST verify a sorted closed inventory of
safe relative regular non-link paths, size, and SHA-256 values, and the absence
of extras. On POSIX, it MUST also verify exact file modes. Windows does not
provide equivalent POSIX mode bits; operators must manage access using the
bundle directory's Windows ACL. Verification failure MUST stop before an import or tool
invocation. The manifest MUST state `authenticity: false`: co-located hashes
provide deterministic consistency and tamper detection, not signer identity,
provenance, or authenticity. The exported bundle remains an offline,
operator-controlled process under the same-user trust boundary. It adds no
network listener, remote-worker support, agent launch, target contact, approval
consumption, or execution authority.

The 28-ID inventory, generated metadata, and bundle contract do not by
themselves close issue #334. Closure still requires executable evidence for all
twelve reconciled scenarios and repository-owner approval of the pending
retired-execution scope amendment, or implementation of the original execution
scope. No amendment is approved by this specification.

## Offline review operations (#361, #362, #363)

The general `cops operations` interface registers `detection-quality-review`
and `logging-recommendations`. Detection Quality runs two packaged synthetic
fixture suites through the existing offline evaluator. It does not select a
caller-supplied plugin, fixture, report, path, command, URL, credential, or
authorization. The registered specialist, workbench, and skill are fixed as
`cops-detection-engineer`, `detection-quality-workbench`, and
`detection-quality-review`. All public states include
`execution_authorized: false`.

`python -m cops operations list|start|advance|status|cancel|recover|resume|mcp`
and the installed `cops` executable share one allowlist. Local stdio MCP
`tools/list` declares `cops_start`, `cops_advance`, `cops_status`, `cops_cancel`,
`cops_recover`, and `cops_resume` from the same definitions. Discovery is inert.
Stateful CLI commands accept one bounded UTF-8 JSON object on stdin and return
one JSON line on stdout. MCP uses newline-delimited JSON-RPC 2.0. Both return
`cops.operations-response/v1` with either a verified
`cops.operation-state/v1` result or a bounded, sanitized error.

Requests are closed JSON objects. Each carries `schema_version` equal to
`cops.operations-<action>-request/v1`. `start` requires `operation`,
`request_id`, and `request_text`. The operation must be one of the two registered
names; the request text must positively and unambiguously request the selected
packaged review. `advance`, `cancel`, `recover`, and `resume` require `run_id` and
`expected_version`; `status` requires `run_id`. No additional fields are
accepted. Duplicate keys, nonfinite values, oversized documents, and unknown
operations fail at the boundary. `request_id` is an opaque bounded ASCII token;
`run_id` is generated by the server.

Admission resolves the registered workbench once and binds the original request
digest, selection, packaged input fingerprint, and runtime snapshot into one
recoverable idempotent reservation. An identical retry returns the same run;
changed inputs under the same request ID conflict. A process death after the
reservation cannot expose an incomplete successful admission. State changes
compare the observed version. `status` performs verified replay without
evaluation and reconciles a lost response.

`advance` claims the next outstanding suite, Sentinel before Splunk, and
evaluates it while holding a private per-run process lock. The claim and
accepted receipt use short, independent storage transactions. `recover`
reclaims an abandoned claim without evaluation; an active evaluator retains
its claim. `resume` evaluates only outstanding suites in order. `cancel` can
commit independently while evaluation runs; a late result cannot supersede
cancellation. Completed and cancelled runs are terminal. Every returned
receipt binds a verified report to the packaged rule, schema, fixture cases,
telemetry, and aggregate metrics; replay re-verifies saved evidence and input
fingerprints. Integrity, storage, platform, or snapshot failures fail closed.

The bundled synthetic oracle is 18 total cases, 15 evaluated and three
missing-field/schema errors: two Sentinel `IPAddress` and one Splunk
`ScriptBlockText`. It has zero false positives and zero false negatives.
Precision and recall remain withheld while telemetry is missing. This does not
qualify a live detector. The existing Triad CLI/MCP, five Copilot tools,
`request`, directory-based `ask`, host adapters, and pilot checkpoints remain
independent of this operation state.

### Durable specialist assignment and return (#362)

Each claimed Sentinel or Splunk stage now persists one
`cops.detection-quality-assignment/v1` before evaluation. It binds the run,
stage, claim version, policy, installed input and runtime snapshot digests,
resolved registered specialist, packaged skill implementation and digest,
ordered fixture case IDs, and completion condition. The target is resolved
from the installed registration, not a caller field. Status exposes the
active assignment, and accepted receipts include its assignment ID and report
digest. The fixed evaluator emits a `cops.detection-quality-return/v1` bound
to that assignment. Return acceptance verifies all bindings, the packaged
report schema, case semantics, and the canonical digest of the exact synthetic
report. Replay verifies the saved assignment and receipt without evaluating.

An identical return redelivery gets the original receipt even after restart
or a later stage. A conflicting return, stale claim, cancellation, changed
input, runtime snapshot drift, altered report, or changed registered target
fails closed. Concurrent deliveries have one durable winner. The local host
still owns specialist invocation; the target label and checksum are integrity
and routing evidence, not an authenticated remote producer identity. The
interface adds no peer transport, scheduler, executable plan or authority.

### Security Logging Advisor review (#363)

`logging-recommendations` uses the same CLI, local stdio MCP, and private run
store. It reviews two packaged synthetic repository contexts in order:
`complete-context`, then `partial-context`. Each stage produces four draft
recommendations; the partial context retains one coverage gap. The fixed
specialist is `cops-logging-architect` in `security-logging-advisor`. Accepted
receipts bind the assignment and deterministic report. A run allows at most
three durable evaluator claims, including retries after recovery. It cannot
make a fourth claim after the budget is exhausted.

Logging state lists each unfinished stage and its reason in
`outstanding_stages`. Cancellation during evaluation marks the active stage
`cancelled_during_evaluation` and subsequent stages
`not_started_due_to_cancellation`. A late evaluator result cannot add a receipt
or start another stage. These packaged examples do not establish live logging
coverage or authorize a configuration change.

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
directory. New runs bind to the authenticated physical Git checkout root,
or the physical working directory outside a checkout. An authenticated
capacity import preserves a historical subdirectory binding for its existing
run IDs and request keys, including retired keys, only from the exact
original working directory. Those runs share the canonical checkout quota.
The state root is the private `cops-triad` child of the existing absolute
`XDG_STATE_HOME` (or the platform's local user-state directory when unset).
The runtime snapshot is a deterministic SHA-256 over the installed or source
Triad service, transport, workflow, store, and storage-security helper bytes.
Reopening with a different checkout identity,
snapshot, unsafe storage, incompatible history, or tampered evidence fails
closed. Operator retention verifies an imported terminal run using its saved
snapshot from that original working directory. The API accepts no storage path,
command, destination, executable plan, credential, signing material, or
authorization claim.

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
| Deliver separately | The shared registry and generated catalog now own package-wide operation mapping, the 23 `org.cops/operations.json` manifests, inert feature inventory, lifecycle/delegation, and deterministic standalone export. These components remain separate from the narrower Triad service and do not confer execution authority. |
| Exclude | The older lab-style exported runtime, worker-backed dispatch, caller-controlled authority, and `requirements-mcp.txt` / `pyproject.toml` MCP SDK addition would expand this slice's execution or dependency surface. The local transport uses the standard library and never grants execution authority. |

Draft PR #370 remains untouched. Issue #334 stays open until all twelve
reconciled acceptance scenarios have executable delivery evidence and the
repository owner approves the pending retired-execution scope amendment, or
the original execution scope is implemented. No amendment is approved here.
Synthetic fixtures, wheel installation, hosted checks, native host
qualification, and independent human review are separate evidence types.
