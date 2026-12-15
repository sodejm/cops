# Persistent orchestration run store (#383)

## Scope and authority

`cops.orchestration_store.RunStore` records local run handoffs. It does not execute a
plan, grant an approval, route an agent, or change the retirement decision in ADR
0002. Callers supply a trusted private state root, a physical checkout directory,
and a SHA-256 snapshot identity covering the checkout content they intend to
resume. The store verifies the checkout directory identity and snapshot on every
operation. A caller must independently authorize any future execution.

## API and public contracts

`RunStore(state_root, checkout_dir, snapshot_sha256)` accepts absolute, symlink-free
POSIX directories. `create_run(plan_sha256)` creates an unpredictable 32-character
lowercase hexadecimal `run_id` at version 0. `append_transition(run_id,
expected_version, handoff, evidence)` records one handoff and one evidence reference,
then advances the version by one. `read_run(run_id)` returns one coherent snapshot.
All three methods return the closed `cops.orchestration-run/v1` document. Run IDs
are validated before use as path components.

The handoff is exactly `{handoff_id, from_actor, to_actor}` with opaque, bounded
identifiers. Actors are labels, not principals or grants. The evidence argument
is exact UTF-8 JSON **bytes** containing an object. The store hashes these exact
bytes with SHA-256, deduplicates equal evidence within a run, and verifies the
bytes on read. The public evidence entry contains the original JSON text so a
caller can recover the original bytes with UTF-8 encoding. History records
`version`, `handoff_id`, `evidence_sha256`, and the local persistence status
`recorded`. A stale version or duplicate handoff is a conflict; no rows from
that attempt survive. Following an uncertain client outcome, read history and
decide whether to retry from its observed version.

`run_response(run)` and `error_response(error)` build the closed
`cops.mcp-response/v1` application payload. The `ok` and `error` branches are
exclusive. This contract does not implement an MCP transport.

`create_run_idempotent(...)` reserves a request key before initializing its run.
One reservation index retains at most 64 active request-key reservations. At
capacity, an exact request-key retry with the same plan, policy, snapshot, and
initial payload binding returns the previously reserved run; a new request key
raises `RunCapacityExceeded`. The merged single-store tests exercise namespace-like
offline, delegation, Detection Quality, and Triad identifiers in one index. The
PR #401 production entry points resolve separate indexes, so that evidence does
not establish one checkout-wide production limit.

The required shared-capacity correction derives both `checkout_dir` and a
separate capacity scope from the same canonical, authenticated physical Git
checkout root for all four production entry points. Offline and delegation may
continue to use `INSTALLATION_ROOT` as a runtime-evidence input, but not as their
production local-store namespace or capacity scope. On POSIX, a non-Git
installed-wheel caller may use its physical current working directory as an
explicitly bounded scope; root/subdirectory equivalence must not be inferred
without a Git marker or an explicit trusted root. Native Windows is unsupported
for this shared-capacity path and fails closed until private-state and Git-scope
trust have a DACL-backed equivalent to the POSIX owner/mode boundary. These
shared production semantics remain a delivery requirement, not evidence of a
delivered implementation. The correction PR, exact reviewed head, merge SHA,
containing-main SHA, local/package/bundle gate, hosted run IDs, security scans,
and review-thread disposition are all **PENDING**.

## Storage and limits

Storage is `<state-root>/<checkout-key>/<run-id>/run.sqlite3`, with idempotency
reservations in `<state-root>/<checkout-key>/reservations.sqlite3`; the checkout
key is a SHA-256 of the physical checkout path. Raw paths and device/inode values
are private binding metadata, omitted from public documents and errors. Private
directories are 0700 and the database and rollback journal are 0600, regular,
single-link files owned by the effective user. POSIX descriptor-relative,
no-follow traversal checks the path and its identity before and after SQLite
opens. The trust boundary assumes an honest same-user host and a local filesystem
with working SQLite locking; same-user hostile races cannot be fully prevented
by Python's path-based SQLite binding.

SQLite uses schema version 1, `trusted_schema=OFF`, foreign keys, DELETE rollback
journals, FULL sync, and finite lock waits. Creation and append use `BEGIN
IMMEDIATE`; reads use a transaction for a coherent multipart snapshot. A read
may open the database read-write to permit SQLite to recover a valid crash
journal before switching to query-only mode. Incompatible schema versions,
inconsistent rows, invalid evidence hashes, or unsafe storage fail closed.
The reservation capacity count and insertion execute within the same `BEGIN
IMMEDIATE` transaction inside one reservation index, so concurrent requests
racing for that index's final slot cannot both commit.

The required correction contract calls for a shared capacity pool beneath the
canonical operations state home, partitioned by authenticated physical checkout
scope while leaving each surface's private run and reservation records in its
local namespace.
Shared admission uses a bounded durable intent so a crash cannot make a slot
both invisible and unavailable. The delivered correction source and tests must
define the shared-pool paths, schema, permissions, locking order, and recovery
rules. This specification records the intended contract without claiming
delivery before the pending evidence fields above are populated.
Admission through either a public caller or a direct Python API must use the same
bounded pool protocol. If an attested migration inventory omits a known legacy
local store, the checkout scope is not ready: admission and retirement must refuse
before changing the pool or any local index rather than treating the omitted store
as empty.

At most 1,024 transitions and distinct evidence values are retained per run.
Each evidence value is at most 65,536 bytes, with at most 16 nested levels and
4,096 total JSON container members/items. Duplicate object keys, non-finite
numbers, malformed JSON, and invalid UTF-8 are rejected. These bounds apply
before persistence and on read.

## Acceptance

The executable feature covers restart persistence, two-writer compare-and-swap,
interrupted transaction rollback, checkout/snapshot drift, and a concurrent
final-slot reservation race with same-key replay at capacity inside one
`RunStore`. Unit cases cover source schemas; invalid IDs and payloads; unsafe
paths, permissions and links; corruption and incompatible versions; and effective
SQLite controls. A separate isolated wheel check verifies installed API and
schema contents. Synthetic evidence proves local consistency, not source
authenticity or execution authority. Platform qualification is reported
separately for each host.

Acceptance for shared-capacity correction delivery additionally requires
production-entrypoint regressions proving one 64-active-reservation limit for the
same authenticated checkout across offline, delegation, Detection Quality, and
Triad; isolation between different checkout scopes; Git root/subdirectory
equivalence; the documented POSIX non-Git fallback; and native-Windows
fail-closed behavior. It also requires exact migration,
reconciliation, crash, lost-acknowledgement, tamper, physical-alias, hot-journal,
65-active, 1,025-tombstone, omitted-legacy-store, direct-API-bound,
whole-batch-tombstone-headroom, crash-safe-retiring-intent, retention-preflight,
and retirement-ordering regressions. Installed-wheel,
standalone-bundle, supported-platform, hosted, and security-review evidence must
all identify the exact reviewed correction revision. Exact-digest retry must be
authenticated at every durable migration and upgrade checkpoint; changed valid
database content, same-path replacement, upgraded local-binding tamper, and saved
manifest tamper must fail closed. The current single-store selectors do not
establish these properties. Correction PR/head/merge, package, hosted, scan, and
review-thread evidence remains **PENDING**.

The correction acceptance target is a v5 migration-progress protocol, but
delivery evidence must identify the actual capacity-state and migration schema
rather than infer delivery from this specification. Inventory captures each
listed legacy database exactly once through a private file-descriptor-bound path
and derives its physical identity, byte digest, bounded row counts, and semantic
digest from that captured image. Before use, the implementation revalidates the
database, state-root, and namespace identities and rejects a new or changed
rollback journal, WAL, or SHM sidecar. Direct inspection admits no more than 256
stores, 64 MiB per image, 256 MiB total image data, 32 schema objects, and 8 MiB
for an individual SQLite value and cumulative or serialized semantic material.
Reservation rows remain bounded by 64 active requests, 1,024 tombstones, and
one binding record; each public manifest entry is at most 64 KiB.

An ordered, digest-bound manifest is committed before any legacy local upgrade.
Durable per-store progress authenticates original and upgraded database identity
and content, original schema version, stable legacy creation timestamp, expected
v4 semantics, and import state. Every exact-digest retry validates manifest,
progress, and imported-pool agreement before mutation or `ready`. Missing,
extra, reordered, or tampered progress; changed valid content; same-path
replacement; hardlink aliases; and sidecar races fail closed. A migrating v4
pool with imported entries but no v5 progress fails closed before DDL. Delivery
must separately prove that an existing ready v4 pool remains readable and ready
and upgrades atomically on the next writer, that a genuine hot rollback journal
is rejected and preserved without recovery mutation, and that a new or changed
rollback journal, WAL, or SHM sidecar fails closed. It must also prove an idempotent
empty-inventory lost-acknowledgement retry, and a ready exact retry that returns
the durable receipt after an authenticated legitimate local write. Exact field
names, constants, source revision, and regression selectors remain **PENDING**
until the correction is delivered and pinned.

## Operator retention

The local operator may preview eligible reservations with `cops state retire
--before <RFC3339>`. Preview is the default and does not mutate state. Applying
requires `--apply <plan-digest>` matching the exact current preview, including
the authenticated run version. Apply rechecks the saved reservation and run
version while holding write locks. Terminal offline, delegation, Detection
Quality, Triad, and Security Logging runs may be retired; Security Logging's
fenced `budget_exhausted` state is terminal. Only queued offline runs and
prepared delegations support explicit `--abandon-run`; active Detection Quality,
Triad, and Security Logging runs cannot be abandoned by retention.
Surface classification comes from the authenticated first journal event. An
operator-selected request ID prefix cannot make a public operation look like an
offline run or delegation, while authenticated offline and delegation journals
must remain consistent with their reserved prefixes. RFC3339 cutoffs are
converted with integer calendar arithmetic, preserving exact microsecond input
without rounding a boundary forward.

The operator command discovers the checkout-bound namespaces used by every
public surface: the configured offline installation state, the current
checkout's `cops-operations` state, and its `cops-triad` state. Each existing
namespace and saved runtime snapshot receives a separate digest-bound plan, so
applying one reviewed digest cannot partially retire another state root or a
run written by a different runtime snapshot. Missing namespaces are ignored
without being created; malformed existing namespaces fail closed.

In the current per-index implementation, retirement first marks the reservation
as deleting, removes its private run database, then atomically replaces the
reservation with a durable local tombstone.
Retries carrying the original digest recover those boundaries. Same-key start
or transition attempts fail closed once the mark commits. Tombstones never
evict: the bounded table holds at most 1,024 entries and fails closed when full,
so an expired idempotency key cannot silently execute again. Retired entries do
not consume the active reservation limit. A bounded legacy reservation listing
permits recovery of stores that predate the shared 64-reservation limit.

Under the required shared-pool correction, public retirement must preflight a ready,
migrated pool before opening a local store through any migration or recovery path.
It must prove tombstone headroom for the complete reviewed batch before mutating
any member, create a durable crash-recoverable retiring intent, persist each local
tombstone, and only then release the one matching slot in the authenticated
checkout scope. A crash may leave durable authenticated per-entry progress, but
no successful response may report a partially completed batch. An exact retry
with the same retirement digest must resume that progress without double release.
Admission intents are recoverable through the bounded operator
`reconcile-capacity` path. Retirement intents are recoverable only by exact
`retire` retry and cannot be discarded by admission reconciliation. If the pool
is missing, unmigrated, inconsistent,
or known incomplete because an attested inventory omitted a legacy store,
retirement must fail with a sanitized error and leave pool and local database
bytes unchanged. The delivered source must implement and test an intent-mediated
recovery protocol; this pending specification does not claim that implementation
is delivered. Retention remains an operator CLI; it does not become an MCP method.
The 1,024 durable-tombstone bound remains fail closed, with no automatic eviction
or key reuse; safe compaction requires a separate reviewed design. The correction
contract does not itself fence a same-user writer that violates the operator's
hard stop-the-world `quiesced=True` attestation; historical custom roots and such
writers remain explicit operator-owned residuals.

## Pending shared-capacity migration and reconciliation

The correction requires an explicit operator migration rather than silently
combining historical indexes. `cops state migrate-capacity` must preview a private,
absolute inventory of every known local index, including an explicit empty
inventory, without creating or recovering state. Apply must bind the inventory
digest, require inventory-completeness and `quiesced` attestations, and produce a
durable result that an exact retry can recover after a lost acknowledgement. It
must refuse before pool or local mutation when the aggregate would contain 65
active reservations or 1,025 tombstones. Historical custom offline roots remain
the operator's inventory responsibility. Final file-ownership, symlink,
physical-alias, manifest-tamper, legacy-schema, and hot-journal behavior must match
the reviewed correction tests before this paragraph is changed to implemented.
Migration, reconciliation, admission, and retirement Python APIs must enforce
their own explicit item, byte, path, and work bounds; the CLI is not the sole
resource-control boundary. A known local store omitted from the attested inventory
makes the scope incomplete and blocks both admission and retirement before mutation.

A crash can leave a bounded shared admission intent pending. Such intents must be
visible to the operator and must never expire or reclaim capacity automatically.
`cops state reconcile-capacity` must bind an absolute authenticated checkout
scope, an RFC3339 cutoff, a reviewed plan digest, and a `quiesced` attestation.
Apply must be exactly retryable after a lost acknowledgement; any changed plan
requires a new preview. The delivered correction must define and test which
durable local reservation evidence authorizes reclamation.

A crash can likewise leave a bounded retiring intent after shared preflight and
before all local tombstones and shared releases complete. It must remain visible,
capacity-conservative, and exactly retryable until recovery proves every local
tombstone and its corresponding single-slot release. Neither reconciliation nor
ordinary admission may discard it. Batch retirement must reserve enough tombstone
headroom for every selected local index before creating the first retiring intent
or mutating any local store.

Both migration and reconciliation treat `quiesced=True` as an operator
stop-the-world attestation. The code does not fence another same-user legacy
writer, so a writer that violates quiescence can commit local state after the
operator's census or after a headless shared-pool change. Operators must quiesce
old writers and inventory historical custom roots before apply. Non-Git scope
equivalence remains limited to an explicit trusted root; physical current working
directories are otherwise distinct. These are residual boundaries; the
correction contract does not enforce host-wide writer exclusion.
