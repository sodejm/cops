# COPS project context

**COPS — Cyber Operations Playbook Suite** is a catalog-driven project for
portable cybersecurity plugins, agents, skills, and deterministic local tools.
Product packages use the category-first path `plugins/<category>/<plugin-id>/`.
The current catalog contains Security Logging Advisor, SOC Investigation Workbench,
Sentinel Hunt Workbench, Attack Path Workbench, and Attack Surface Planner.

Python 3.14+ implements the host-neutral `python3 -m cops` operator interface,
local tools, and package validation. Markdown holds instructions and durable
evidence boundaries; JSON holds catalogs, manifests, package contracts, schemas,
fixtures, and examples. The operator path uses only the standard library. Pytest
and pytest-bdd are contributor dependencies for executable acceptance scenarios.

## Local run persistence

`cops.orchestration_store.RunStore` records bounded handoffs and exact evidence
bytes in a private SQLite database bound to a caller-supplied checkout and
snapshot identity. Its versioned run and MCP-response JSON schemas are
application data contracts. The store does not dispatch agents, implement MCP
transport, or grant execution authority. See the
[run-store specification](../specs/orchestration-run-store.spec.md) and the
[retirement decision](../docs/decisions/0002-lab-engine-retirement.md).

`cops.triad_workflow.TriadWorkflow` adds deterministic normal and critical
review replay with zero through three revisions after the initial round. It
retains objections and escalates unresolved or authorization-expanding results;
completion remains non-authoritative. See the
[Triad workflow specification](../specs/triad-workflow.spec.md).

The Linux SSH supervisor supports an explicit owner-configured offline-only
construction path. Its standard scoped mode remains the default; offline mode
requires the signed offline research profile and cannot configure external scope,
credentials or egress. Both retain durable cleanup recovery before admission.
This does not establish deployed SSH or independently administered observer
readiness. See [the supervisor guide](../docs/WORKER_SUPERVISOR.md).

`catalog/plugins.json` is the canonical inventory. Each package has a `package.json`
governance contract, root `plugin.json`, `.claude-plugin/plugin.json`, at least one
canonical product skill, a safe demo, deterministic checks, and explicit structural,
offline, host-installation, and live-integration states. Root-generated marketplace
indexes must never become independent sources of truth.

## Headless tools, inventory, and distribution

The shared `tools` CLI and standard-library stdio MCP expose exactly 28 operations:
19 stateless supplied-data transforms, seven durable run/delegation operations,
and the inert `cops.features.list` and `cops.features.info` inventory routes. The
generated inventory currently contains 273 feature rows and one manifest for each
of the 23 catalog packages. Its single unresolved dynamic CLI declaration remains
explicitly unsupported, and inventory results always report
`execution_authorized: false` and `package_feature_complete: false`.

The standalone exporter copies the reviewed COPS runtime graph to a new absolute
destination and records a closed, sorted file inventory. Its launcher verifies
safe regular non-link paths, modes, sizes, SHA-256 values, and absence of extras
before importing COPS. This is internal consistency and tamper detection, not
source provenance or authenticity; the manifest records `authenticity: false`.
Neither discovery nor export grants execution authority, authenticates a peer,
qualifies live providers or native hosts, or substitutes for independent human
review. Issue #334 remains open pending verified evidence for all twelve final
scenarios and repository-owner approval of the proposed retired-execution scope
amendment, or implementation of the original execution scope. No amendment has
been approved.

The local MCP lifecycle boundary has integrated-source hardening evidence under
issue #399 at immutable revision `55556c1ccdbd8fc72848c83522623c6a3cb403e3`.
PR #400 merged bounded stdio transport to main at
`06a1c15c9a88dc568b9cf6a1e6409f868cd7498d`, and PR #401 merged the shared
reservation-store behavior at `5e7c84cdd9451ef357972442960d46b0394eb6f5`.
Oversized unfinished frames terminate after a bounded prefix. Within one
`RunStore` reservation index, PR #401 enforces an atomic limit of 64 request
rows and checks exact-key replay before rejection. Its named tests use one store
with namespace-like ID prefixes; the PR #401 production baseline resolves
offline/delegation, operations, and Triad callers to separate reservation indexes,
so it does not establish one checkout-wide production limit. The required source
correction and production-entrypoint regressions must preserve the approved
checkout-wide contract. The approved target keeps the
checkout-wide contract: a pool under the canonical operations state home is
partitioned by a capacity scope derived from the canonical authenticated
physical Git checkout root across offline, delegation, Detection
Quality/operations, and Triad. Production `RunStore.checkout_dir` local
namespaces use that same authenticated physical root; offline/delegation keeps
`INSTALLATION_ROOT` only as its separate runtime-evidence input. On POSIX, an
installed-wheel operation outside a Git worktree may use the physical current
directory as capacity scope; root/subdirectory equivalence is not inferable
without a Git marker or explicit root. Native Windows is intentionally
unsupported for this shared-capacity path and fails closed because its private
state and Git-scope trust checks do not yet implement a DACL-backed equivalent
to the POSIX owner/mode boundary. The required shared-capacity correction must
implement existing-index census and recoverable migration, old-writer quiescence
attestation,
operator-attested historical custom-root inventory (including an explicit
empty inventory), and operator-visible, authorized reclamation of pending
shared reservations after a crash. The migration requires an
explicit private inventory, digest-bound apply, and both inventory-completeness
and quiescence attestations, including explicit empty inventory. Reconciliation
requires an absolute capacity scope, cutoff, digest-bound apply,
and quiescence attestation; pending admission intents never expire
automatically. Preview remains noncreating and nonrecovering, and aggregate
migration refuses before pool or local-index mutation above 64 active
reservations or 1,024 tombstones.
That correction contract also makes admission and retirement refuse before
mutation when an attested inventory omits a known legacy store, enforce explicit
item/byte/path/work bounds in direct Python APIs as well as the CLI, and preflight
public retirement before opening a local store through migration or recovery.
Retirement must reserve tombstone headroom for the whole reviewed batch, persist
a crash-recoverable retiring intent, write each local tombstone, and only then
release its matching shared slot. A crash may leave durable authenticated
per-entry progress, but no successful response may report a partially completed
batch. Exact retry with the same retirement digest must resume that progress
without double-releasing capacity. Admission intents are recovered through the
bounded operator `reconcile-capacity` path; retirement intents are recovered
only by exact `retire` retry and cannot be discarded by admission reconciliation.
These semantics and named regressions are delivery
requirements, not current evidence. The correction PR, exact reviewed head,
merge SHA, containing-main SHA, local/package/bundle gate, hosted run IDs,
CodeQL/security/Snyk results, and review-thread disposition are all **PENDING**.
Exact-digest retry must be authenticated at every durable migration and upgrade
checkpoint; changed valid database content, same-path replacement, upgraded
local-binding tamper, and saved manifest tamper must fail closed. Documentation
must repin the delivered capacity-state/migration schema and identity/digest
mechanism rather than assuming the proposed v5 design. Final evidence must cover
an existing ready v4 pool that remains readable and ready until an atomic
next-writer upgrade, a migrating v4 pool with imported entries but no v5 progress
that fails closed before DDL, phase-bound retry, physical aliases, and new or
changed WAL/rollback-journal/SHM sidecars. A genuine hot rollback journal must be
rejected and preserved without recovery mutation. Those claims remain **PENDING** until
the exact correction revision and named regressions are available. Documentation
merge evidence is tracked in #399, while live-deployment
qualification for any future provider or bridge remains separately scoped and is
not an issue #399 closure gate. Operator retention is exposed
only through `cops state retire --before`; there is no MCP retention method. Its
dry-run, digest-bound apply, and explicit-abandon contract preserves retired-key
replay with at most 1,024 durable tombstones: retirement refuses before
mutation at the limit, a crash-state `deleting` row reserves the last slot,
retired keys continue to return `idempotency_expired`, and automatic eviction or
key reuse is forbidden. Capacity exhaustion requires a separately designed and
reviewed safe-compaction follow-up. Retention PR #402 merged at
`4436224985df349e83f5e6a4e43f8f15988b7725` from reviewed head
`16ce1f89805596fa8c14bfe79f1f0cb794e9003e`; issue #399 must record the documentation merge and final closure evidence.
This documentation distinguishes merged source from live-deployment
qualification. Independent human threat-model validation does not block an
already authorized implementation merge, but it is a hard issue #399 closure
gate: the issue must remain open until the user records the independent
reviewer, date, accepted final integrated revision, and disposition of every
finding. Interim retention review head
`e1b0afcc1fee7efd6ee240e59167143d9e96c08b`, saved-runtime-binding fix
`72b7fb05da407b5ff4b70188f247dd7ba9a31dd4` (delivery cherry-pick
`930b086`), and hot-run-journal fix
`6fbb367cc6ff8d87f5db5fdca39b77b5c17da79f` (delivery cherry-pick in reviewed
#402 head `16ce1f89805596fa8c14bfe79f1f0cb794e9003e`) discover the existing offline,
public-operations, and public-Triad state roots by default without creating
missing state; skips an absent optional XDG parent only when its configured path
is syntactically valid; leaves an empty default dry-run without new state
directories; freezes one reservation-record snapshot so a concurrent insert
cannot desynchronize plan construction; partitions plans by each reservation's
persisted runtime snapshot;
uses authenticated persisted evidence rather than a caller-controlled public ID
prefix to select the lifecycle surface; and checks delegation against its
persisted version. Its cutoff conversion uses integer nanoseconds. Retirement
reopens each run through its saved snapshot and reacquires the evaluation lock
from a quarantined run after a rename crash. It also keeps legacy reservation
schema v2 and a hot reservation rollback journal unchanged during preview,
leaves a clean fresh HOME untouched, retires all 64 candidates with
`RLIMIT_NOFILE=256`, and validates the public `idempotency_expired` response
against the bundled schema. Authenticated saved admission inputs preserve
terminal Detection Quality and Security Logging classification across runtime
snapshot upgrades and reject tampered bindings as `verification_failed`.
Nonrecovering retention preview and apply preflight preserve genuine hot run
database and journal bytes, existence, and directory entries, while ordinary
`RunStore` reads retain recovery behavior. At exact reviewed #402 head
`16ce1f89805596fa8c14bfe79f1f0cb794e9003e`, the 533.8-second local full-profile
gate passed, including installed-wheel, standalone-bundle, coverage, Ruff, and
pip-audit checks, with 80% coverage. Hosted suite `49395668594` completed
successfully across Headless conformance, Linux, macOS, Windows, lab, SBOM, and
validate; current-head CodeQL/security and Snyk checks also passed. All 11 review
threads were resolved before merge, with no current-head Codex review response.
Post-merge main workflows also passed at `4436224`: repository checks
`49396709302`, security/quality `49396709335`, CodeQL `49396709349`, and docs
site `49396709425`. These results establish merged source, merged-main CI, and exact-head package/bundle evidence. Documentation merge evidence is tracked in #399; live-deployment
qualification for any future provider or bridge requires a separate review before
that deployment and does not block the local source, stdio, and package assessment
or issue #399 closure. The
classifier treats verified Detection Quality `completed`/`cancelled` and Triad
`complete`/`escalated`
records as terminal, while guarding Detection Quality `ready`/`evaluating` and
Triad `waiting` as nonterminal. It permits explicit abandonment only for the
offline `queued` and delegation `prepared` states. Triad has no cancellation
operation. Even terminal records cannot
lose their request-key binding merely to recover reservation capacity because
the public start contracts require an identical-key retry to recover the
original run and changed input to conflict. The implemented expiry path
preserves that contract with a durable tombstone and explicit
`idempotency_expired` response rather than raw reservation deletion. The
1,024-tombstone limit fails
closed; restoring capacity requires a separately reviewed safe-compaction design.
The required shared-pool correction requires preflight of an existing ready pool
before public retirement opens a local store through migration or recovery. It
must reserve whole-batch tombstone headroom, persist crash-recoverable retiring
intent, write each local tombstone before releasing its matching same-scope slot,
and fail closed with pool and local bytes unchanged when the pool is missing,
unmigrated, inconsistent, or known incomplete because an attested inventory
omitted a legacy store. Quiescence is an operator
stop-the-world attestation rather than a same-user writer fence; historical
custom roots and writers that violate it remain deployment residuals.

PARK-derived contributor workflows live under `.agents/`, with generated
`.claude/skills/` copies. Root `AGENTS.md` is canonical across environments.
`make check` combines repository and package contracts, adapter drift checks,
package-declared validation, tests, and BDD scenarios. GitHub Actions also runs a
dependency-free operator smoke test on Linux, macOS, and Windows.

## Package boundaries

- Security Logging Advisor scans local repository signals and supports reviewed,
  cost-aware security logging recommendations. It does not prove security or
  compliance, and host installation remains unverified.
- SOC Investigation Workbench validates analyst-supplied redacted cases, explicit
  evidence associations, hypothesis branches, question dependencies, budgets, and
  review reports. It does not execute queries or response actions.
- Sentinel Hunt Workbench owns 12 gold hunt definitions, profiles, renderers,
  deterministic curated and adversarial reference tests, and generated platform
  adapters. Its evaluator is not Kusto or Microsoft Sentinel; tenant behavior,
  cost, latency, false positives, host activation, and live integration remain
  unverified.
- Attack Path Workbench analyzes illustrative local exports and records conditional,
  evidence-linked paths without contacting a live graph provider.
- Attack Surface Planner checks an approved scope manifest and four pinned local
  export types before producing passive hypotheses and a test plan. It performs no
  tenant, DNS, or endpoint requests, and a discovery finding does not grant
  authorization for active testing.

SOC-to-Sentinel handoff is an explicit, guarded integration boundary. Co-location
in this repository does not establish compatibility or release readiness. Package
validation must continue to fail closed when required version or integrity evidence
is absent.

## Bounded WebSocket replay

The Web API workbench's approved Python integration now includes a standard-library
RFC 6455 text subset. `cops/web_api/websocket.py` operates on an already pinned,
scope-checked socket and one deadline; it has no separate connector, approval
authority or shared session store. WebSocket version 1 operations bind exact
messages and frame/byte/time budgets, while HTTP version 2 operation digests stay
compatible. Package-local runtime synchronization includes the new module.
Mandatory local-service acceptance distinguishes completed protocol evidence from
partial/unknown outcomes. The CLI remains offline/preview-only. These controls
do not qualify OS/network isolation or production providers.

## Shared evidence SDK

`cops.evidence` and `cops.connectors` provide opt-in versioned evidence contracts,
finite acquisition budgets, exact-destination HTTPS, ephemeral authentication and
private transactional interruption recovery. Graph and Azure Resource Graph
fixtures exercise the shared lifecycle; other connector plans remain design-only.
Portable plugins must explicitly declare and distribute a compatible SDK before
adoption. See the [SDK specification](../specs/shared-evidence-sdk.spec.md) and
[guide](../docs/EVIDENCE_SDK.md) for raw/normalized evidence, security and migration.

## Local MCP authorization assessment

The `foundry-agent-harness` package binds a complete synthetic authorization
batch to one signed COPS Action Plan before starting its fixed peer and target
processes. The target evaluates its own principal, audience, tenant, tool scope,
delegation, expiry, revocation, and replay rules independently of COPS approval.
A private canary ledger records read disclosures and write effects separately
from peer requests and target decisions. Batch limits stop further admission and
cleanup is observed. Partial failures preserve completed evidence and usage, with
all snapshot failures and ordered recovery actions reported.

This is a POSIX local fixture with logical expiry and revocation. It does not
establish external provider interoperability, Windows execution, operating-system
egress enforcement, or durable endpoint orchestration. See the
[specification](../specs/agent-mcp-laboratories.spec.md) and
[package guide](../plugins/offensive-security/foundry-agent-harness/README.md).

## Model and effort advice

`cops.routing.model_advisor` classifies bounded tasks and ranks exact model/effort
pairs from a fresh operator-supplied catalog. It validates catalog shape,
availability, access, capabilities, tier, and supported effort, then emits
`cops.model-advice/v1` through both route CLIs. Catalog records are assertions;
the module does not probe providers, authenticate entitlement, dispatch work, or
change settings. The workbench plugin exports the skill and guide while command
execution requires a COPS checkout. See the
[specification](../specs/model-effort-routing.spec.md) and
[operator guide](../docs/model-effort-routing.md).

## Assessment budget fixture

`cops.assessment_budget` is an opt-in, engagement-scoped SQLite admission ledger
with a synthetic dispatcher. It atomically charges child attempts and retries,
keeps uncertain dispatches reserved across cancellation and restart, signals
active fixture callbacks on cancellation, and binds the operator's price
assumptions to the policy. The provider gateway emulator assessment reserves
each dispatch before sending it and retains uncertain attempts. The
current ledger does not establish provider billing or authorize a paid call.
Gateway provider adapters use explicitly supplied scoped credentials and exact HTTPS
targets; disposable adapter tests do not qualify a live provider deployment.
See the [budget specification](../specs/aggregate-assessment-budgets.spec.md)
and [operator guide](../docs/ASSESSMENT_BUDGETS.md).

## Authenticated execution boundary

High-consequence execution requires an authorization signed over the complete
immutable Action Plan snapshot and the expected worker identity. A separate approval
authority holds verifier trust, the active Engagement, and the protected approval
store. The worker presents only the authorization identifier and exact plan through a
local control channel bound to its process credentials and worker identity. The
worker checks the plan against an owner-provisioned
`cops.worker-capability-inventory/v1` measurement artifact, checks Linux sandbox
readiness, and asks the authority to verify and atomically consume the authorization
before dispatch. The inventory records worker identity, exact tool
versions, platform capabilities, measurement time, and measurement source. It is a
trusted provisioning input; COPS does not populate it through runtime host discovery.
For each external adapter launch, the worker separately verifies an
operator-provisioned platform SHA-256 and the adapter's pinned upstream executable
revision. Linux launches bind the version probe and operation to the same held staged
inode through `/proc/self/fd`; unsupported platforms fail closed. Raw stdout and
stderr are bounded during collection. A timeout or raw-output overflow suppresses
all retained bytes before redaction and persistence. The worker reserves a unique
evidence inode before dispatch, revalidates it before a directory-relative
non-following write, and reports post-redaction truncation as a partial result.

HMAC authenticates membership in the shared-key verifier channel and does not provide
non-repudiation because every key holder can mint an authorization. Existing unsigned
or digest-only approval rows migrate to `legacy-untrusted` and cannot execute.
Remote requests use bounded, versioned JSON over SSH with a pinned host key and exact
host and worker identities. The Linux worker requires process sandbox controls for
namespaces, file descriptors, environment, privileges, resources, and output; absent
controls fail closed before approval consumption. Deployments must still provision
separate accounts and protected local paths and verify those host controls in place.
The deployed worker operation path does not yet route provider requests through
an operator gateway. A gateway still requires exact-revision worker, gateway,
identity, isolation, and credential evidence. The worker must run under a
dedicated UID because a hostile same-UID process can still interfere with
worker-owned state.

Remote isolated-worker calls use `cops.remote-worker/v1`: one bounded JSON request
and response over an absolute OpenSSH client configured with one privately staged,
exact known-host pin. SSH configuration, proxies, forwarding, and local commands
are disabled. The response must exactly bind the request identifier, configured
host, and expected worker identity before its payload is returned. This transport
binding does not replace worker-side approval consumption, sandboxing, or egress
mediation.

## Evidence policy

Local pre-push validation pins a reviewed policy and validates the proposed commit
in an isolated checkout. It checks the whole feature branch for meaningful test
updates and blocks scanner or canonical-check failures. The checkout excludes
private untracked inputs but executes repository code with developer permissions;
it is not an OS sandbox. Hooks remain bypassable and do not replace CI. See the
[specification](../specs/local-push-gate.spec.md) and
[installation guide](../docs/LOCAL_PUSH_GATE.md).

Static structure, offline behavior, host installation, and live service behavior
are separate claims. A manifest, generated index, fixture, or local passing test
cannot promote host or live state. Stronger states require a dated, reproducible,
reviewed evidence record under a repository-defined contract.

See [Getting Started](../docs/GETTING_STARTED.md),
[architecture](../ARCHITECTURE.md), [repository layout](../docs/REPOSITORY_LAYOUT.md),
and [adding a plugin](../docs/ADDING_A_PLUGIN.md).

## Optional artifact parsers

The operator core remains standard-library based. Binary Sysmon EVTX import uses
the fixed `sysmon-evtx/v1` adapter with `python-evtx==0.8.1` and `hexdump==3.3`
in a resource-limited Linux subprocess. It validates a read-only snapshot before
normalizing supported records; native acquisition is a separate capability.
See [the import specification](../specs/evtx-import.spec.md).

Raw disk/memory imports use the registered POSIX `raw-forensic-image/v1`
adapter, strict versioned metadata, bounded streaming and shared no-follow file
helpers. Integrity, asserted provenance and unperformed analysis remain separate.
See `specs/forensic-import.spec.md` and the forensic service-laboratory case.

Kubernetes containment acceptance uses `isolated-k3s-containment/v1` on a
disposable privileged K3s node, separate from the unprivileged service container.
Both adapters require observed isolation, activity, telemetry and restoration.
The composite gate requires twelve service cases plus real Kubernetes enforcement;
see `docs/KUBERNETES_LABORATORY.md` for pinned prerequisites and host limitations.

Integrated CVE playback shares exact component/advisory binding with the service
laboratory. Real query invocation records distinguish affected and fixed source
identities; missing or unrelated evidence remains insufficient. This is a pinned
synthetic advisory case, with no general non-exploitability or provider claim.

Consent remediation now requires tenant-bound grant, service-principal and sign-in
exports with explicit completeness and observation windows. Offline correlation
returns targets only for exact identity joins. Isolated acceptance must revoke
the selected synthetic grant while preserving an unrelated grant; production
Entra and session/hunt operations remain unverified.

Exposure playback requires complete, in-window DNS, connection and authentication
evidence for each exact endpoint. Its isolated lab observes a fixed non-forwarding
DNS answer plus actual vulnerable/corrected HTTP responses. Incomplete coverage
and DNS failures cannot clear an audit; production discovery remains unverified.

Supply-chain laboratory acceptance uses a registered offline installer for two
reviewed synthetic wheels. Actual installed-code HTTP behavior, source hashes,
tamper rejection and cleanup augment the artifact assessor. The strict gate
requires its pinned installer; arbitrary packages and registry execution remain
unsupported. See `docs/SERVICE_LABORATORY.md` for prerequisites and evidence limits.

The [Detection Quality pilot](../docs/detection-quality-pilot.md) completes a two-suite offline review from one request. Copilot chat and the CLI use the same routing and verification. Chat retains the accepted run ID for resuming from verified suite receipts.

## Harness compatibility

Use specs/harness-compat.spec.md, its executable scenarios and the ordered
docs/session-plans/harness-compat.json handoff for #404. For a disposable
Spec Kit rehearsal use `uvx --from git+https://github.com/github/spec-kit.git@v1.5.0 specify version`.
Review specification, plan and tasks together with /speckit.analyze and use
/speckit.checklist for requirement gaps when the integration is installed.
Do not initialize over this checkout or use automatic task-to-issue export
for the existing milestone. Keep contributor tooling out of the runtime.
