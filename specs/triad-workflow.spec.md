# Triad workflow persistence

## Scope

`TriadWorkflow` is an offline state machine over `RunStore`. It records review
evidence; it does not dispatch agents, authenticate actor labels, approve a
plan, or grant execution authority.

## Durable protocol

`start()` validates the complete policy before creating a run, then appends a
`cops.triad-policy/v1` transition from `coordinator` to `primary`. Critical runs
accept zero through three revisions after the initial round and default to two.
Normal runs have no review revisions.

`submit()` receives the trusted caller's expected role separately from the
untrusted JSON evidence. The closed `cops.triad-result/v1` object binds the
result to the run ID, immutable plan SHA-256, predecessor handoff ID, new
handoff ID, role, and zero-based revision. Objections are bounded `{code,
summary}` objects. Exact submitted bytes are appended only after all bindings
and ordering rules pass.

For a normal run, primary completes the workflow unless it requests expanded
authorization. A critical round is ordered primary, skeptic, auditor. After an
auditor result, a material objection returns to primary while another revision
is permitted; otherwise the workflow completes or escalates at the cap.
Authorization expansion always escalates and never changes authority.

`resume()` verifies the RunStore integrity chain and deterministically replays
the policy and every result. Persisted completion is evidence state only and is
not permission to execute.

## Failure behavior

Malformed, duplicate-keyed, substituted, stale, duplicate, out-of-order, or
mismatched results fail before append. RunStore compare-and-swap resolves
concurrent submissions. Replay rejects altered evidence, unexpected handoff
actors, incompatible schemas, and impossible state transitions. The append-only
objection log retains objections superseded by later revisions.
