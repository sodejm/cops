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
Offline operations, delegation, Detection Quality, Security Logging, and Triad
stores bind their local reservation indexes to one shared capacity pool for the
authenticated physical checkout. All state roots and runtime snapshots in that
checkout share its 64 active-or-pending slots; a different authenticated physical
checkout has an independent 64-slot scope even when it uses the same capacity
database. At capacity, an exact request-key retry with the same plan, policy,
snapshot, and initial payload binding returns the previously reserved run; a new
request key raises `RunCapacityExceeded`.

`create_run` supports direct starts on an unbound legacy store. It rejects
explicit capacity configuration, a persisted capacity binding on an ordinary
reopen, or an unreadable reservation index before creating a run. Capacity-bound
callers use `create_run_idempotent`.

## Storage and limits

Storage is `<state-root>/<checkout-key>/<run-id>/run.sqlite3`, with a local
idempotency index in `<state-root>/<checkout-key>/reservations.sqlite3`. A
capacity-bound local index is identity-bound to the canonical shared pool at
`<capacity-root>/reservation-capacity.sqlite3` and to its authenticated physical
checkout scope. The checkout key is a SHA-256 of the physical checkout path. Raw
paths and device/inode values are private binding metadata, omitted from public
documents and errors. Private directories are 0700 and the database and rollback
journal are 0600, regular, single-link files owned by the effective user. POSIX
descriptor-relative, no-follow traversal checks the path and its identity before
and after SQLite opens. The trust boundary assumes an honest same-user host and a
local filesystem with working SQLite locking; same-user hostile races cannot be
fully prevented by Python's path-based SQLite binding.

### Shared-capacity admission and migration

The shared pool is an admission authority, not a best-effort cache. A new writer
fails closed until an operator has reviewed a canonical inventory and explicitly
applied its SHA-256 digest with both quiescence and inventory-complete
attestations. This includes an explicit empty inventory: absence of a reservation
index in known default roots does not prove that no custom historical state root
exists. Preview is read-only and does not create the capacity root or pool,
recover a rollback journal, upgrade a local index, or otherwise mutate an
inventory entry. Apply re-censuses known roots while holding the pool lock and
rejects a missing, unexpected, unsafe, changed, or oversubscribed inventory before
pool or local mutation. Before upgrading a legacy index, inventory inspection
validates reservation and tombstone identifiers, digests, timestamps, and
retirement state. Within a saved namespace, a request key or run ID can
identify only one reservation or tombstone, even across identifier columns.
A durable manifest and receipt let an exact-digest retry resume safely after
an uncertain acknowledgement. A different digest fails closed. On a fresh
POSIX installation, the operator apply can create the
default private state path after validating the inventory digest and both
attestations. Preview and rejected digests leave that path absent.

For an existing v4 local index, capture verifies the saved shared pool, scope,
and store key against current physical identities before any write. A verified
empty version-zero pool left by an interrupted initial write can be initialized
only by exact attested apply. A nonempty or malformed version-zero pool and
SQLite sidecars fail closed.

The shared pool uses schema v5 to retain one migration-progress record per
ordered inventory entry. The record binds the original database identity and
SHA-256, a stable timestamp for legacy row upgrades, the expected v4 content,
and the upgraded database identity and SHA-256 after import. An exact-digest
retry authenticates every pending and imported local index and compares each
imported pool row with its local source before it writes. A local deleting
row imports as retiring with its original retirement digest. The inventory
counts committed tombstones and in-progress deletions together against the
replay tombstone bound before apply. Apply repeats the authentication
check under the final pool transaction before marking the migration ready. A
partially imported v4 pool without those progress records fails closed; it
requires operator recovery from a verified pre-migration state.
An already-ready v4 pool keeps its v4 schema during routine writes because its
legacy manifest cannot be backfilled with authenticated progress. Its exact
saved-inventory retry remains a read-only success after those writes.

A historical offline or delegation reservation can reside in the
installation-root namespace. Continuation requires a ready pool, the import
receipt for its recorded inventory, and the exact local store identity bound to
the current physical checkout. An exact request or run selector uses the saved
snapshot and checks the local reservation and journal. A changed runtime cannot
resume a historical evaluation. A terminal result can be replayed, and status,
cancel, and recovery remain available. An existing delegation still requires
its reviewed request binding when accepting a response. Authenticated historical
stores participate in operator retention and replay tombstones continue to
expire their original keys. Runtime reads honor SQLite locks and can recover
an interrupted transaction in the shared pool. Operator preview uses immutable
reads and refuses a rollback journal.

Legacy public Operations and Triad records used the exact physical working
directory as their namespace. From that directory, an authenticated import
can route the exact saved request or run in the current checkout. The current
runtime must match the saved snapshot for public lifecycle actions. Operator
retention can authenticate a terminal historical record using its saved snapshot
and expire its original key. New requests use the checkout root namespace.

Admission first records a shared `pending` intent that counts toward the 64-slot
scope, then materializes the local reservation and promotes the shared row to
`active`. An exact same-key writer retry repairs its own interrupted pending
intent. Older unresolved intents require an operator preview bound to the
physical checkout, cutoff, classifications, and digest. With explicit quiescence,
the exact plan promotes a materialized intent or tombstones and removes a headless
intent. Reconciliation is bounded to 64 intents, is receipt-backed for safe retry,
and never treats age alone as authorization to expire a key.

SQLite uses schema version 1, `trusted_schema=OFF`, foreign keys, DELETE rollback
journals, FULL sync, and finite lock waits. Creation and append use `BEGIN
IMMEDIATE`; reads use a transaction for a coherent multipart snapshot. A read
may open the database read-write to permit SQLite to recover a valid crash
journal before switching to query-only mode. Incompatible schema versions,
inconsistent rows, invalid evidence hashes, or unsafe storage fail closed.
The shared checkout-scope capacity count and insertion execute within the same
`BEGIN IMMEDIATE` transaction, so concurrent state roots racing for the final
slot cannot both commit.

At most 1,024 transitions and distinct evidence values are retained per run.
Each evidence value is at most 65,536 bytes, with at most 16 nested levels and
4,096 total JSON container members/items. Duplicate object keys, non-finite
numbers, malformed JSON, and invalid UTF-8 are rejected. These bounds apply
before persistence and on read.

## Acceptance

The executable feature covers restart persistence, two-writer compare-and-swap,
interrupted transaction rollback, checkout/snapshot drift, a concurrent
cross-root final-slot race with checkout isolation, explicit empty-inventory
migration, headless pending-intent recovery, and retirement at the shared
tombstone boundary. Unit cases cover source schemas; invalid IDs and payloads;
unsafe paths, permissions and links; corruption and incompatible versions; and
effective SQLite controls. A separate isolated wheel check verifies installed API
and schema contents. Synthetic evidence proves local consistency, not source
authenticity or execution authority. Platform qualification is reported
separately for each host.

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

Public continuation of an authenticated imported run can recover valid rollback
journals in the shared capacity database and the existing local reservation
index. Canonical Triad status and advance recover an interrupted shared-pool
write through the same runtime read mode. Continuation lookup does not create
a missing local index. Retirement
preview leaves databases and sidecars unchanged when recovery is pending. During
candidate classification, it marks the affected reservation as `verification_failed`.

For a capacity-bound store, retirement first verifies the ready pool and claims a
shared `retiring` intent for every candidate while reserving the entire batch's
tombstone headroom. Those checks precede any local schema upgrade, deletion, or
capacity release. It then marks the local reservation as deleting, removes its
private run database, atomically creates the local tombstone, and finally replaces
the shared request with a shared tombstone. A shared retiring intent continues to
consume its active slot until durable local retirement can be published. Retries
carrying the original digest recover those boundaries; another digest fails
closed. Same-key start and run transitions fail closed after the shared
retiring intent commits, including before the local deleting marker. Exact
operator retry authenticates each committed local tombstone against its shared
intent or matching published tombstone before reporting success. A matching
durable shared intent can resume an interrupted retirement even if separate
reservations have changed the current preview. Recovery revalidates the intent
under the shared transaction before deletion.
Local and shared tombstones never evict: each bounded table holds at most 1,024
entries and rejects the whole retirement or headless-reconciliation batch before
mutation when insufficient headroom remains, so an expired idempotency key cannot
silently execute again. Successfully retired entries do not consume the active
reservation limit. A bounded legacy reservation listing permits recovery of
stores that predate the shared 64-reservation limit.
