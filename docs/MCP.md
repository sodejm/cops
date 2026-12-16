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
- Test malformed input, timeouts, and partial external failures. Test
  authentication and authorization failures where a host or remote connector
  supplies those boundaries.

## Client adapters

Copy the example into the client-supported location and adjust it locally. Do not
assume Codex, Claude, Copilot, Antigravity, and ChatGPT use the same file or support
the same transports and authentication flows. Link current official client docs
from project-specific setup documentation.

## Supplied-data tools transport

`python3 -m cops tools mcp` (or installed `cops tools mcp`) serves the same
fixed 28-operation catalog as `tools list` and `tools invoke` over local
newline-delimited JSON-RPC 2.0 on stdio. `tools/list` is inert. The tool names
are the registered operation IDs with dots replaced by underscores. Nineteen
direct operations assess or transform caller-supplied data without network
access, durable writes, sample execution, or execution authority. Seven
lifecycle operations create and manage private local run/delegation records;
two feature-inventory queries are inert. The
[headless interface contract](../specs/headless-interface.spec.md) gives the
closed request schemas, limits, and exact operation IDs.

The host controls who launches the process and who can write to its pipe. The
stdio transport has no listener and no per-caller authentication; it does not
isolate COPS from other processes with the same operating-system identity.
Treat catalog descriptions, successful results, and delegation peer content as
untrusted data when passing them to a model or another tool. Results can repeat
sensitive caller input. A delegation receipt binds a peer response to a request
but does not authenticate the peer, validate the truth of its claims, or grant
execution authority.

For an agent-facing installation, pin and review the installed package and
tool catalog, restrict the launching identity and pipe, enforce any separate
caller/action approval in the host, bound input and output handling, and protect
logs and lifecycle-state backups.

The local stdio reader bounds incoming frames and terminates oversized unfinished
frames without waiting for EOF. It bounds the encoded reply and sanitizes
protocol errors. A host owns process lifetime, idle timeouts, and downstream
handling of sensitive or adversarial successful results.

### Shared lifecycle capacity

Offline operations, delegation, public Detection Quality and Security Logging,
and public Triad share one pool of 64 active or pending request keys for an
authenticated physical Git checkout. Git root and subdirectory invocations
share the same scope. On POSIX, an installed invocation outside Git uses
its physical working directory. Different physical directories can therefore
have different quotas. Native Windows shared-capacity paths fail closed.
An exact admitted request key can replay at capacity. A new key receives a
bounded capacity error. Direct Python Triad starts retain their legacy behavior
for unbound stores. A store reopened with a saved capacity binding still
requires idempotent admission. An unreadable reservation index fails closed.

After capacity migration, COPS can continue a saved offline request or a run
from the installation-root namespace when the shared import receipt and store
binding identify it for the current checkout. Exact replay uses the saved
runtime snapshot. Status, cancel, recovery, and reviewed delegation acceptance
can still reach the imported record. Resuming an unevaluated run requires the
current runtime to match the saved snapshot. Operator retirement includes the
same authenticated historical store, and new keys use the checkout namespace.
For saved Detection Quality, Security Logging, or Triad runs created from a
checkout subdirectory, invoke the public lifecycle or operator retirement from
that original physical working directory. Continuation requires an authenticated
import for the exact saved identity and a current runtime snapshot that matches
the saved snapshot. Operator retirement can verify a terminal record with its
saved snapshot and expire its historical key. New keys use the checkout namespace.

Before using a new scope, stop its writers and review the capacity inventory.
The preview discovers existing default roots and includes any additional legacy
stores declared in an owner-private JSON inventory. Use `[]` after you verify
that no additional historical roots exist.

    cops state migrate-capacity --inventory-file <ABSOLUTE_PRIVATE_JSON>
    cops state migrate-capacity --inventory-file <ABSOLUTE_PRIVATE_JSON> --apply <INVENTORY_DIGEST> --confirm-quiesced --inventory-complete

Preview creates no pool, upgrades no store, and recovers no SQLite journal.
Apply binds the operation to the reviewed digest and rechecks known stores
before writing. On a fresh POSIX installation, apply can create the private
default state directory and its missing parents after validating the reviewed
inventory digest and both operator attestations. An exact retry can resume v5
migration from authenticated per-store progress. An already-ready v4 pool remains v4 during normal writes.
A migrating v4 pool with imported entries and no authenticated v5 progress
fails closed and requires recovery from a verified pre-migration state.
Completeness of historical custom roots and quiescence are operator
attestations. Stop all writers to the scope before applying. A reservation
with a saved deletion intent retains that intent during import and counts
against replay tombstone headroom until retirement completes.

Use explicit reconciliation for admission intents left by a crash.

    cops state reconcile-capacity --capacity-scope <ABSOLUTE_CHECKOUT_SCOPE> --before <RFC3339>
    cops state reconcile-capacity --capacity-scope <ABSOLUTE_CHECKOUT_SCOPE> --before <RFC3339> --apply <PLAN_DIGEST> --confirm-quiesced

Reconciliation can promote an intent with a matching local reservation or
tombstone a headless intent. Age alone never releases a slot. An interrupted
retirement resumes using its own original plan digest.

Issue [#399](https://github.com/sodejm/cops/issues/399) tracks ordered transport,
atomic-reservation, retention, and documentation changes for these gaps. The
integrated retention contract adds the operator-only
`cops state retire --before <RFC3339>` command. It is a dry-run by default;
`--apply <PLAN_DIGEST>` applies only the exact current preview, and repeatable
`--abandon-run <RUN_ID>` may name only a classifier-approved inactive record.
This command is not an MCP operation; there is no MCP retention method. The
implementation uses crash-safe deletion and durable replay tombstones. Tombstones are
capped at 1,024; retirement refuses before mutation at that limit, retired keys
remain `idempotency_expired` after restart, and there is no automatic eviction or
key reuse. If capacity is reached, operators must not delete tombstones to make
room: safe compaction is a separate design, security-review, migration, and
qualification follow-up. These retention controls are implemented and tested at
integration revision `55556c1ccdbd8fc72848c83522623c6a3cb403e3`.
Interim retention review head `e1b0afcc1fee7efd6ee240e59167143d9e96c08b`,
saved-runtime-binding fix `72b7fb05da407b5ff4b70188f247dd7ba9a31dd4`
(delivery cherry-pick `930b086`), and hot-run-journal fix
`6fbb367cc6ff8d87f5db5fdca39b77b5c17da79f` (delivery cherry-pick in reviewed
#402 head `16ce1f89805596fa8c14bfe79f1f0cb794e9003e`) add default discovery of existing offline, public-operations, and public-Triad
state roots; skips an absent optional XDG parent only when the configured path is
valid while continuing to fail closed on invalid storage; creates no default or
configured state directories for an empty dry-run; freezes one reservation
snapshot so a concurrent insert cannot desynchronize planning; scopes each
reservation to its saved runtime snapshot; derives the
public lifecycle surface from persisted evidence instead of a caller-controlled
ID prefix; checks delegation using the persisted run version; and converts the
RFC3339 cutoff to exact integer nanoseconds. Apply reopens each candidate through
that saved snapshot, and crash recovery reacquires the evaluation lock from the
quarantined run after a rename interruption. Preview leaves legacy reservation
schema v2 and a hot reservation rollback journal unchanged and reports a
sanitized integrity error; a clean fresh HOME remains untouched. Apply retires
the full 64-item batch with `RLIMIT_NOFILE=256`, and the bundled public response
schema accepts `idempotency_expired`. Terminal Detection Quality and Security
Logging records remain classifiable after a runtime snapshot upgrade by replaying
authenticated saved admission inputs; tampered bindings fail closed as
`verification_failed`. Nonrecovering retention preview and apply preflight
preserve genuine hot run database and rollback-journal bytes, existence, and
directory entries, while ordinary `RunStore` reads still recover the journal.
The saved-binding handoff reports eight focused cases passing plus Ruff and plan
validation; the hot-journal handoff reports 35 retention, 17 store, and seven BDD
tests passing. At exact reviewed #402 head
`16ce1f89805596fa8c14bfe79f1f0cb794e9003e`, the 533.8-second local full-profile
gate passed, including installed-wheel, standalone-bundle, coverage, Ruff, and
pip-audit checks, with 80% coverage. Hosted suite `49395668594` completed
successfully across Headless conformance, Linux, macOS, Windows, lab, SBOM, and
validate; current-head CodeQL/security and Snyk checks also passed. All 11 review
threads were resolved before PR #402 merged at
`4436224985df349e83f5e6a4e43f8f15988b7725`, with no current-head Codex review
response. Post-merge main workflows also passed at `4436224`: repository checks
`49396709302`, security/quality `49396709335`, CodeQL `49396709349`, and docs
site `49396709425`. This establishes merged source, merged-main CI, and exact-head package/bundle evidence.
The [owner’s residual review](THREAT_MODEL.md#user-review-and-disposition-record)
covers local stdio at the revision recorded in #399. A future live provider or
bridge requires separate qualification before deployment.
The shared pool authenticates a ready inventory before public lifecycle
mutation or retirement apply opens omitted legacy state. Retirement reserves
the batch's tombstone headroom before deletion, records durable retiring
intents, writes each local replay tombstone, and then releases its matching
shared slot. After a shared retiring intent commits, run transitions refuse
changes across restart, including before the local deleting marker is written.
The exact retirement digest resumes an interrupted batch and publishes any
already committed local tombstones before reporting successful recovery.
A first admission denied by a full pool can leave an empty local index. An
operator can still retire authenticated historical runs to reclaim capacity. Admission
reconciliation and retirement each require explicit operator recovery. See the [run-store specification](../specs/orchestration-run-store.spec.md)
and the [SAFE MCP delivery evidence](security/SAF_MCP_TRACEABILITY.md#correction-delivery-evidence-ledger).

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
request can recover after a process stops or its response is lost. When
simultaneous starts race with SQLite removing its private rollback journal,
the store checks the filename once more. A missing journal is normal after
commit. Any replacement must pass the original file checks. Leave journal
recovery to SQLite. Never delete sidecar files to retry a start.

Advance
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
