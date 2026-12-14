# Durable offline operation workflows

The COPS `tools` CLI and local stdio MCP expose 19 direct supplied-data
operations and seven local lifecycle operations. The direct operations are
stateless. A host that needs restart-safe local records can explicitly wrap one
direct request with `cops.run.create`, then execute it with `cops.run.resume`.
These interfaces do not launch an agent, contact a provider, authenticate a
peer, or grant execution authority.

## Configure private local state

Point `COPS_RUNTIME_CONFIG` to an owner-only configuration file. The state
directory must be absolute and must not be a symlink.

```json
{
  "schema_version": "cops.operation-runtime/v1",
  "state_directory": "/absolute/private/cops-operation-state"
}
```

For example, after creating the file at `/private/path/runtime.json`:

```sh
chmod 600 /private/path/runtime.json
export COPS_RUNTIME_CONFIG=/private/path/runtime.json
```

The environment variable selects the installation configuration; operation
requests cannot override the state directory. World-readable configuration,
relative state paths, symlinked state, legacy dispatch settings, incompatible
legacy records, and tampered payloads fail closed. Run and delegation records
share a maximum of 64 `offline:` and `delegation:` records.

## Queue and resume one offline operation

`cops.run.create` accepts a nested `cops.operation-request/v1` for any of the
19 direct operation IDs. Creation validates, binds, and queues the request; it
does not execute it.

```sh
printf '%s\n' '{"schema_version":"cops.operation-request/v1","operation_id":"cops.run.create","request_id":"create-1","arguments":{"request":{"schema_version":"cops.operation-request/v1","operation_id":"cops.work.request","request_id":"work-1","arguments":{"task":"Review the supplied evidence summary.","artifacts":["evidence:case-17"]}},"idempotency_key":"example-run-1"}}' | python3 -m cops tools invoke --request -
```

A successful creation contains a `cops.operation-run/v1` with a generated
`run_id`, `state: "queued"`, `attempt: 0`,
`cancellation_requested: false`, and `operation_result: null`. Repeating the
same content with the same idempotency key returns the original run. Reusing
the key for different content is rejected.

Use the returned run ID in a closed request. `resume` claims the queued record,
runs the preserved offline handler, and commits its result through the same
`RunStore` event model:

```sh
printf '%s\n' '{"schema_version":"cops.operation-request/v1","operation_id":"cops.run.resume","request_id":"resume-1","arguments":{"run_id":"RUN_ID"}}' | python3 -m cops tools invoke --request -
```

`cops.run.status`, `cops.run.cancel`, and `cops.run.recover` use the same
single `run_id` argument. Status never invokes the nested operation. Cancel can
preserve a terminal cancellation while an operation is running, so a late
result cannot replace it. Recover returns an existing terminal result or
reclaims only an abandoned nonterminal claim. Competing resume or recover
attempts fail while a process owns the claim.

If cancellation is recorded while the local evaluator is active and that
worker then crashes, recovery closes the record as `cancelled` without
rerunning the handler. It retains the active attempt count and a null operation
result. Repeating recovery through CLI or MCP returns that same terminal record
without appending another event.

Public durable states are `queued`, `running`, `succeeded`, `cancelled`,
`failed`, and `partial`. Most successful nested handlers produce a succeeded
run. A deliberately blocked direct result, such as `cops.work.escalate`, is
preserved in the nested envelope and produces a failed durable run. A durable
state is lifecycle evidence, not approval for an external action.

### Runtime binding and transition ceiling

Creation binds a bounded runtime snapshot of installed `cops` Python sources
and packaged or declared runtime asset roots. Status, resume, cancel, and
recover recompute that snapshot; drift is rejected before the preserved handler
executes. This protects the declared runtime boundary, but does not attest the
interpreter, standard library, operating system, or undeclared resources.

Run history is capped at version 1024. The boundary sequence is queued at 1021,
claimed at 1022, recovered after an interrupted worker at 1023, and terminally
cancelled at 1024. A recovered version 1023 run cannot be resumed because a new
claim would consume the last terminal slot; cancellation remains available to
close it.

## Exchange bounded delegation evidence

Delegation preparation records a task and optional binding labels. If either
`specialist_id` or `skill_id` is supplied, both are required. An
`operation_id` is allowed only with that recipient pair.

```sh
printf '%s\n' '{"schema_version":"cops.operation-request/v1","operation_id":"cops.delegate.prepare","request_id":"prepare-1","arguments":{"task":"Review the supplied case.","scope_ref":"tenant-a","specialist_id":"cops-soc-analyst","skill_id":"soc-investigation-planning","operation_id":"cops.soc.next"}}' | python3 -m cops tools invoke --request -
```

Preparation returns a generated `delegation_id`, a `binding_digest`,
`state: "prepared"`, and `execution_authorized: false`. COPS does not deliver
the task to a peer. A host may later submit peer-supplied evidence:

```json
{
  "schema_version": "cops.operation-request/v1",
  "operation_id": "cops.delegate.accept",
  "request_id": "accept-1",
  "arguments": {
    "delegation_id": "DELEGATION_ID",
    "peer_response": {
      "binding_digest": "BINDING_DIGEST",
      "scope_ref": "tenant-a",
      "notes": ["Peer claims the supplied result is relevant."]
    }
  }
}
```

Pass that object to `python3 -m cops tools invoke --request -`. Acceptance
returns `state: "accepted"`, preserves the peer response, sets
`verification: "untrusted_peer_claims_only"`, and retains
`execution_authorized: false`. Generic acceptance is strictly one-use. After
the first successful call, every later call for the same delegation—including
an identical cross-transport redelivery or a concurrent loser—is rejected with
`delegation_replayed`. Rejection does not change the saved accepted response or
append another event. Binding or scope substitution, a mismatched declared
operation result, and a peer-supplied `execution_authorized` field are also
rejected.

PR #394's Detection Quality specialist-return flow is a separate typed
assignment-and-receipt contract. Its exact return redelivery remains
idempotent; that operation-specific receipt behavior does not apply to
`cops.delegate.accept`.

Specialist, skill, operation, scope, and actor values are untrusted binding
labels. Catalog `skill_references` are source-provenance labels and may not be
readable paths in an installed wheel. Neither kind of label authenticates a
person, process, package, or peer.

## Transport and evidence boundaries

The local stdio MCP exposes the same 26 declarations and result envelopes as
the CLI. For example, its `tools/call` name for `cops.run.status` is
`cops_run_status`, with `{"run_id":"RUN_ID"}` as arguments. MCP opens no
network listener, and discovery creates no lifecycle state.

Source and installed-wheel restart tests exercise the offline CLI/MCP contract
in their tested environments. They do not establish native host integration,
live-provider behavior, peer transport or identity, multi-user isolation, or
independent human security review. PR3 must add `cops.features.list`,
`cops.features.info`, deterministic standalone export, and final parity for all
twelve scenarios in the issue #334 reconciliation matrix.
