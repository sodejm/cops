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
logs and lifecycle-state backups. PR #400 merged bounded stdio transport to main
at `06a1c15c9a88dc568b9cf6a1e6409f868cd7498d`, and PR #401 merged atomic
single-index reservation behavior at
`5e7c84cdd9451ef357972442960d46b0394eb6f5`. Within one `RunStore` index it
enforces a 64-reservation limit and checks exact-key replay before capacity
rejection. Its named shared-cap tests use one store with namespace-like ID
prefixes. The PR #401 production baseline resolved offline/delegation,
operations, and Triad callers to separate indexes, so that evidence does not
establish one checkout-wide production cap. The correction delivery must supply
the four-surface contract below. Its PR, exact reviewed head, merge revision,
combined-main revision, local/package/bundle gates, hosted/security checks, and
review disposition are all **PENDING**; this description is not delivery
evidence. Oversized unfinished frames terminate each local MCP
reader after a bounded prefix. Hosts should still enforce process
deadlines and output-consumption limits for a misbehaving peer. A remote bridge or
live provider requires its own identity, authorization, endpoint, and data-flow
review. See the [SAFE MCP framework assessment](THREAT_MODEL.md#safe-mcp-framework-assessment-2026-12-14)
for the current source-based risk mapping and remaining validation.

The baseline two review transports used reservation indexes separate from the
offline/delegation index. Each index had the same 64-row bound, and exact-key
replay was checked before capacity rejection within that index, but the split
production roots permitted aggregate reservations above the intended
checkout-wide limit. Until the correction delivery fields above are filled,
restrict callers and monitor every state root rather than treating PR #401's
single-store evidence as production-topology coverage. The required correction
contract keeps quota
per authenticated checkout scope in a pool under the canonical operations state
home. All four public surfaces derive the same capacity scope and production
`RunStore.checkout_dir` local namespace from the canonical authenticated
physical Git checkout root. Offline/delegation continues to bind runtime
evidence to `INSTALLATION_ROOT`; that evidence input is not the production
checkout namespace. On POSIX, an installed wheel outside a Git worktree may
use the physical current directory as the capacity scope; a root and its
subdirectory cannot be treated as equivalent without a Git marker or explicit
trusted root. Native Windows is unsupported for this shared-capacity path and
fails closed because its private-state and Git-scope trust checks do not yet
provide a DACL-backed equivalent to the POSIX owner/mode boundary. Adopting the
pool also requires a census
and recoverable migration of existing indexes, quiescence of old writers, and an
operator-attested inventory of historical custom offline roots, including an
explicit attestation when that inventory is empty. Pending shared reservations
left by a crash must remain visible and reclaimable through an authorized
recovery path rather than being hidden or silently dropped. The correction's
operator migration requires a private inventory file, digest-bound apply, and
both quiescence and inventory-completeness attestations; even an empty census
must be explicit. The following command shape records the intended operator
contract, not a delivered CLI promise; verify the final merged `--help`, exact
source revision, and package/bundle behavior before operational use. Its
provisional operator entry point is
`cops state migrate-capacity --inventory-file <ABSOLUTE_PRIVATE_JSON>`, followed
by `--apply <INVENTORY_DIGEST> --confirm-quiesced --inventory-complete` for the
same inventory. Reconciliation uses
`cops state reconcile-capacity --capacity-scope <ABSOLUTE_CHECKOUT_SCOPE>
--before <RFC3339>` for preview and adds
`--apply <PLAN_DIGEST> --confirm-quiesced` for the exact plan. Pending admission
intents never expire automatically. Preview must remain noncreating and
nonrecovering, and aggregate migration must refuse before pool or local-index
mutation at 65 active reservations or 1,025 tombstones. These are required
semantics, not claims of delivery. Their exact source selectors and all
correction delivery fields remain **PENDING**.
Final qualification must also identify the delivered capacity-state/migration
schema. An existing ready v4 pool must remain readable and ready, with any v5
upgrade occurring atomically on the next writer; a migrating v4 pool that has
imported entries but no authenticated v5 progress must fail closed before DDL.
Lost-ack retries must authenticate every durable phase. Exact regressions must
reject valid-content mutation, same-path replacement, physical database aliases,
and new or changed WAL/rollback-journal/SHM sidecars without treating a
structurally valid database as the original. A genuine hot rollback journal must
be rejected and preserved without recovery mutation. The final evidence must
name the implemented identity/digest mechanism; this guide does not assume that
a proposed v5 format was delivered.

The in-progress correction's intended v5 acceptance protocol is provisional,
not delivery evidence. It captures each listed legacy database once through a
private file-descriptor-bound path and derives the physical database identity,
byte digest, bounded row counts, and semantic digest from that captured image.
Before using the image, it must revalidate the database, state-root, and
namespace identities and reject rollback-journal, WAL, or SHM sidecars that
appear or change. Direct inspection is intended to admit at most 256 stores,
64 MiB per database image, 256 MiB across the inventory, 32 schema objects, and
8 MiB for any individual SQLite value and for cumulative or serialized semantic
material. Reservation and replay rows remain bounded by 64 active requests,
1,024 tombstones, and one binding record; each public manifest entry is bounded
to 64 KiB.

The intended protocol commits an ordered, digest-bound manifest before any
legacy local upgrade. Per-store progress then authenticates the original and
upgraded database identity and content, original schema version, stable legacy
creation timestamp, expected v4 semantics, and import state. Every exact-digest
retry must validate manifest, progress, and imported-pool agreement before it
mutates state or returns `ready`. Missing, extra, reordered, or tampered
progress; valid-content mutation; same-path replacement; hardlink aliases; and
sidecar races must fail closed. A migrating v4 pool with imported entries but no
v5 progress must fail closed before DDL; ready-v4 compatibility must be proven.
After `ready`, an exact retry may return the durable receipt despite an
authenticated legitimate local write, and an empty-inventory retry after a lost
acknowledgement remains idempotent. Final field names, constants, selectors,
and compatibility behavior must be repinned from the delivered source; all are
**PENDING**.

The correction must also bound item count, bytes, paths, and work in its
direct Python APIs, not only in CLI parsing. A known legacy store omitted from the
attested inventory must block admission and retirement before either the pool or
a local index changes.

### Provisional v5 operator review contract

The following is the implementation-independent acceptance checklist for the
eventual operator guide. It does not establish that the correction has shipped;
the source revision, final command help, schema names, constants, and regression
selectors are all **PENDING**.

1. Preview is bounded, noncreating, nonrecovering, and nonmutating. It captures
   each declared legacy database once through a private descriptor-bound path,
   validates the exact supported schema before any content query, and rejects
   unexpected generated/virtual columns, schema objects, aliases, or SQLite
   sidecars.
2. Apply requires the exact reviewed inventory digest plus explicit
   inventory-complete and quiescence attestations. An omitted known store,
   changed identity/content/path/ordering, or changed rollback journal, WAL, or
   SHM state fails before pool or local-index mutation.
3. The durable manifest precedes any local upgrade. Per-store progress binds
   the original captured image, upgraded binding, schema version, stable legacy
   creation time, expected semantics, and import state. Exact retry resumes only
   that authenticated plan; missing, extra, reordered, or tampered progress and
   same-path replacement fail closed.
4. A `ready` receipt is returned only after manifest, progress, and pool imports
   agree. Ready-v4 compatibility, interrupted-v4 fail-closed behavior,
   empty-inventory lost-ack retry, and a post-ready legitimate local write each
   require distinct exact-revision evidence.
5. Public retirement first authenticates a ready, complete shared pool and the
   exact reviewed batch. It reserves tombstone headroom for the whole batch,
   persists a crash-recoverable retiring intent, writes each durable local
   tombstone, and only then releases the matching same-scope slot. A crash may
   leave authenticated per-entry progress, but no successful response may report
   a partially completed batch. An exact retry with the same retirement digest
   resumes that progress without double-releasing capacity.
6. Admission, migration, reconciliation, and retirement enforce the same item,
   byte, path, and work bounds in direct APIs as at the CLI. Pending admission
   intents remain visible until explicit digest-bound operator
   `reconcile-capacity`; retirement intents are recoverable only by an exact
   `retire` retry and cannot be discarded by admission reconciliation. Neither
   intent type expires automatically.

Quiescence remains an operator stop-the-world attestation, not an enforced
writer fence. Historical custom roots, hostile same-user writers, non-Git scope,
native Windows support, and the 1,024-tombstone/no-compaction boundary remain
explicit residual decisions for the final reviewer even if every acceptance
selector passes.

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
site `49396709425`. This establishes merged source, merged-main CI, and exact-head package/bundle evidence. Documentation merge evidence is tracked in #399. Qualification of a future live provider or bridge deployment is separate scope and does not block this local source/stdio/package assessment.
Transport PR #400 and capacity PR #401 have merged to main at the exact revisions
above; retention PR #402 is also merged. PR #401 remains historical single-index
evidence rather than proof of a shared production pool. The correction delivery
must establish the shared production pool and migration/upgrade regressions;
all correction source and qualification fields remain **PENDING**. Issue #399 records documentation
merge evidence. Exact-head wheel and standalone-bundle checks passed as described
above, but live hosted deployment remains unqualified. The classifier
verifies Detection Quality `completed`/`cancelled` and Triad
`complete`/`escalated` as terminal, and refuses their nonterminal
`ready`/`evaluating` and `waiting` states. Only offline `queued` and delegation
`prepared` records are explicitly abandonable. Documentation merge evidence for this expiry coverage is tracked in #399. Exact-limit regressions cover
refusal before mutation and a crash-state `deleting` row reserving the last
tombstone slot.

The shared-pool correction contract also couples public retirement to shared
capacity: a ready migrated pool must be preflighted before opening a local store
through migration or recovery. Apply must reserve tombstone headroom for the
entire reviewed batch, durably persist crash-recoverable retiring intent, write
each local tombstone, and only then release its matching same-scope slot. A crash
may leave durable authenticated per-entry progress, but a successful response
must cover the whole batch. An exact retry with the same retirement digest
resumes that progress without double-releasing capacity. A missing,
unmigrated, inconsistent, or known-incomplete pool (including a known legacy
store omitted from the attested inventory) fails closed with pool and local bytes
unchanged. Crash-pending admission intents remain visible to the bounded operator
`reconcile-capacity` flow. Retiring intents remain visible and recoverable only
through exact `retire` retry; admission reconciliation cannot discard them.
Quiescence is an operator stop-the-world attestation,
not an OS or database fence; a same-user writer that violates it can race
migration or commit local state after headless reconciliation deletes an intent.
Historical custom roots and old-writer quiescence therefore remain operator
inventory and deployment residuals. The operator CLI is the only retention and
reconciliation surface; no MCP retention method is added. These shared-pool
semantics and named regressions are the correction acceptance contract. The
correction PR, exact reviewed head, merge revision, combined-main revision,
exact-head full gate, installed-package and bundle qualification,
hosted/security checks, and review disposition remain **PENDING**.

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
