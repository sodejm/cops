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
The checkout-wide reservation index is shared by the offline, delegation,
Detection Quality, and Triad entry points. It retains at most 64 request-key
reservations, regardless of caller namespace. At capacity, an exact request-key
retry with the same plan, policy, snapshot, and initial payload binding returns
the previously reserved run; a new request key raises `RunCapacityExceeded`.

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
IMMEDIATE` transaction, so concurrent requests racing for the final slot cannot
both commit.

At most 1,024 transitions and distinct evidence values are retained per run.
Each evidence value is at most 65,536 bytes, with at most 16 nested levels and
4,096 total JSON container members/items. Duplicate object keys, non-finite
numbers, malformed JSON, and invalid UTF-8 are rejected. These bounds apply
before persistence and on read.

## Acceptance

The executable feature covers restart persistence, two-writer compare-and-swap,
interrupted transaction rollback, checkout/snapshot drift, and a concurrent
final-slot reservation race with same-key replay at capacity. Unit cases cover
source schemas; invalid IDs and payloads; unsafe paths,
permissions and links; corruption and incompatible versions; and effective
SQLite controls. A separate isolated wheel check verifies installed API and
schema contents. Synthetic evidence proves local consistency, not source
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

Retirement first marks the reservation as deleting, removes its private run
database, then atomically replaces the reservation with a durable tombstone.
Retries carrying the original digest recover those boundaries. Same-key start
or transition attempts fail closed once the mark commits. Tombstones never
evict: the bounded table holds at most 1,024 entries and fails closed when full,
so an expired idempotency key cannot silently execute again. Retired entries do
not consume the active reservation limit. A bounded legacy reservation listing
permits recovery of stores that predate the shared 64-reservation limit.
