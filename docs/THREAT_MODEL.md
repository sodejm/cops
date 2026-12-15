# COPS detailed threat-model baseline

## Offline pack after lab-engine retirement

The supported Phase 1 interface installs 38 skills and processes local evidence.
Treat imported telemetry, saved receipts, handoffs and their file paths as
untrusted. Verify the recorded digest and signer before attributing an action,
retain uncertainty for incomplete evidence, and redact sensitive fields in
exports. The CLI rejects retired execution requests before creating job state.
The archive custodian controls access to the pinned source independently of the
installed pack. The [retirement decision](decisions/0002-lab-engine-retirement.md)
records the source identity, restore checks and custody.

The baseline below describes the source revisions identified in each section.
Its laboratory, worker and live-dispatch flows describe the archived engine.

## Status and scope

- **Original source baseline** `42cb017012934839702ce0b939a5cbc9193271ea`
- **Adoption** 2026-10-08
- **Status** Source-based initial model; independent human security review pending.

This model contains attack hypotheses, not validated vulnerability findings.
Existing canonical security documentation and stricter acceptance gates remain
applicable. The E16.01 implementation entry identifies its later source revision;
the original baseline does not establish newer behavior.

The E16.01 local agent/MCP fixture source and pre-existing tests were inspected
at `843e0ed1bcd2eadb167491ba7539713d19748b9b` (merged PR #276). The exact
bundled-case inventory assertion was added at
`50da6d6df8ff89774db89fb33d598ec47d7af754` in PR #293.

COPS distributes security operations plugins and skills, local validation/marketplace tooling and execution/approval support. Capabilities vary by component: the Sentinel hunt workbench is offline and credential-free; other integrations can reach live APIs. No global offline or harmless-execution assumption applies.

## Stateless supplied-data operations boundary

The `tools` JSON CLI and local stdio MCP accept untrusted, caller-supplied data
for exactly 19 registered operations: ten artifact assessments, six SOC case
transformations, and three work-request helpers. One immutable registry supplies
both adapters with operation IDs, schemas, effects, limits, and dispatch. Listing,
describing, or validating that registry is inert. Every declaration denies
network access, durable writes, and sample execution and limits authorization to
supplied-data processing. A successful result is not execution approval or proof
that a live service was contacted.

Closed request and per-operation schemas, an 8 MiB input bound, independent
output bounds, duplicate-key and non-finite-number rejection, maximum depth and
node counts, and sanitized errors constrain malformed input and denial of
service. These controls do not authenticate artifact custody, observations,
case history, tasks, or other source claims. Successful results can still carry
sensitive or adversarial values derived from supplied content; callers must
protect console and MCP output and must not interpret evidence text as
instructions.

The MCP server is newline-delimited JSON-RPC on the launching process's stdin
and stdout and opens no listener. It is a protocol boundary, not an OS sandbox:
the installed COPS code, launching host, operating-system identity, and same-user
processes remain trusted. Termination abandons in-process work because PR1 direct
calls have no durable state or recovery. Catalog `skill_references` identify repository or
package sources that informed an operation. They are provenance labels, not
runtime locators; discovery and invocation do not open them, and referenced
paths may be absent from an installed wheel.

The input contracts provide no control field for a command, output destination,
credential, or delegated authority. A SOC handoff prepares bounded query scope
without executing it. Work-request results explicitly deny execution authority,
and escalation returns a blocked human-review proposal instead of performing an
action. Local deterministic coverage is not installed-wheel or live-provider
qualification and does not constitute independent human security review. The
PR2 lifecycle below can persist and resume an explicitly wrapped PR1 request; it
does not make a direct PR1 call durable. Generated feature inventory and
standalone export have the separate boundary described below; they do not alter
these stateless-operation guarantees.

## Durable supplied-data lifecycle boundary

The seven PR2 lifecycle operations wrap the same 19 supplied-data operations in
one installation-owned `RunStore`. `cops.run.create` validates and queues a
closed request; `cops.run.resume` claims it through a durable store event,
executes the existing offline handler, and commits one verified result. Status,
cancellation, and abandoned-claim recovery read or mutate the same event model.
There is no second guard database or caller-selected state path. Cancellation
can fence a late result, while competing resume and recovery claims fail closed
rather than establishing two winners.

Creation binds a bounded runtime snapshot of installed `cops` Python sources
and packaged or declared runtime asset roots. Each later lifecycle operation
recomputes that snapshot and rejects drift before direct-handler execution. The
event-history ceiling also preserves recovery and terminal capacity: queued
version 1021 can become a claim at 1022, an interrupted claim can recover to
queued 1023, and cancellation can close it at 1024. The recovered version 1023
record is intentionally not resumable.

The runtime configuration is owner-only JSON with schema
`cops.operation-runtime/v1` and an absolute `state_directory`. The launching
host selects the configuration file through `COPS_RUNTIME_CONFIG`; a lifecycle
request cannot select that file or put a state path, executable, target,
credential, network endpoint, model, scheduler, or authority into its
arguments. World-readable configuration, symlinked state, incompatible legacy
dispatch keys, invalid stored payloads, and digest tampering fail closed. The
local operating-system identity, installation, and same-user processes remain
trusted; file permissions and integrity digests are not multi-user isolation
or author authentication.

Run and delegation records share a maximum of 64 `offline:` and `delegation:`
records. Capacity is a denial-of-service bound, not a fairness guarantee.
Delegation preparation stores task-only binding evidence. Acceptance checks the
binding digest and scope and records peer-supplied content as
`untrusted_peer_claims_only`; specialist, skill, operation, scope, and actor
labels do not authenticate a peer or grant execution authority. Generic
acceptance is strictly one-use: after one valid response commits, an identical
or changed redelivery, competing writer, substitution, or attempted
`execution_authorized` claim is rejected as `delegation_replayed` without
altering the accepted receipt or history. The separate PR #394 Detection
Quality specialist-return receipt remains idempotent for an exact typed return.

Local source and installed-wheel restart tests can demonstrate the closed
schemas, private storage, one-RunStore fencing, offline dispatch, and CLI/MCP
parity in their tested environments. They do not qualify native host
integration, live providers, peer transport, independent identity, same-user
isolation, or independent human security review. The final PR3 acceptance and
closure evidence remain pending.

## Generated feature inventory and standalone export boundary

The generated headless inventory describes exactly 28 operations: the 19
stateless operations, seven durable lifecycle/delegation operations, and the
inert `cops.features.list` and `cops.features.info` discovery operations. The
reviewed catalog currently maps 273 feature rows across 23 package manifests,
plus the `cops-core` filter. Rows use only `implemented`,
`externally_delegated`, `blocked_by_prerequisite`, or `unsupported`. One dynamic
CLI declaration remains explicit and unsupported. Both discovery results report
`execution_authorized: false` and `package_feature_complete: false`; neither a
generated manifest nor an absent declaration can promote package completeness.

Generation produces closed operation and feature catalogs, four versioned
operation schemas, and one `org.cops/operations.json` manifest for each of the
23 catalog packages. The standalone exporter accepts only an absent absolute
destination outside the source and package roots with a safe existing parent.
It writes a manifest, launcher, and the reviewed `cops/**` runtime graph. Before
any COPS import, the launcher rejects unsafe paths, links, non-regular files,
missing or extra files, and mismatched mode, size, or SHA-256 values. The
verification-only route performs the same closed-inventory check without
running an operation.

Those hashes establish internal consistency and detect alteration only. The
manifest explicitly records `authenticity: false`; it is co-located with the
content it describes and cannot establish source identity, signer provenance,
or trusted transfer. The source or installed COPS graph, Python interpreter,
operating system, and same-user processes remain trusted. The bundle is an
offline operator interface, not a sandbox, peer authenticator, live-provider
qualification, independent human review, or execution-authority mechanism.
Issue #334 remains open until all twelve final scenarios have verified evidence
and the repository owner approves the pending retired-execution scope amendment,
or the original execution scope is implemented. No amendment has been approved.

## Local headless Triad review boundary

The `triad` JSON CLI and local stdio MCP accept untrusted requests from a
host process. Closed versioned schemas, bounded UTF-8 input and output,
duplicate-key and nonfinite-number rejection, and a fixed operation allowlist
limit what those requests can express. Evidence is data: a role label does not
authenticate the author, and a plan digest does not attest the plan's safety.
The host controls peer launch, conversation content, models and any separately
authorized execution. No Triad state grants execution authority.

The host-selected checkout and deterministic runtime snapshot bind the private
run store and idempotency reservation. A request cannot choose the state path,
command, destination, credential or signing material. Atomic version checks
prevent two competing advances from both committing, and verified replay
detects changed evidence and binding metadata. Private file permissions and
symlink checks protect against accidental disclosure and path redirection;
same-user processes and the local OS remain within the trust boundary.
Integrity hashes detect alteration but do not authenticate a contributor or
protect against an attacker with control of the same user account and code.

Local subprocess and installed-wheel checks demonstrate parser, persistence,
restart and offline behavior in their tested environment. They do not prove
native host integration, multi-user isolation, source provenance or independent
human review. Unsafe storage, unsupported platforms, integrity failure and
runtime snapshot drift must fail closed. Review coverage is tracked under
[R-HEADLESS](security/REVIEW_COVERAGE.md).

## Local headless workbench operations boundary

The host supplies bounded JSON to the operations CLI or local stdio MCP.
Detection Quality selects packaged synthetic Sentinel and Splunk suites.
Logging Advisor selects two packaged synthetic repository contexts.
Neither operation accepts caller-selected paths, commands, reports,
destinations, credentials or authority. Discovery is inert. Each
operation binds the request, selected workbench, packaged inputs and runtime
snapshot to private persistent state. Receipts and input fingerprints are
verified again on replay. The host and its operating-system identity remain
trusted; local hashes are integrity checks, not signatures or protection against
a same-user attacker who can change both code and evidence.

A process lock protects an active evaluation while versioned storage claims and
receipts fence competing advances. Recovery reclaims an abandoned claim without
evaluation; cancellation can commit while evaluation runs and a late result
must not replace it. Lost responses require status reconciliation. Unsafe
storage, incompatible snapshots and altered evidence fail closed. These controls
address duplicate or stale state transitions, not denial of service by a
same-user process or hostile storage. Results describe synthetic fixture
coverage, not production detection efficacy or logging coverage, and
`execution_authorized` remains false.
There is no remote listener, live SIEM connection or live repository inspection
in either operation.

Issue #362 persists a typed assignment at each claim and binds its registered
specialist, installed skill implementation, policy, input, runtime snapshot,
ordered cases and claim version. The fixed local evaluator produces a typed
return. Acceptance checks the exact assignment, report schema, case semantics
and canonical digest for each shipped synthetic suite. Replay verifies the
saved assignment, return and receipt without rerunning the evaluator. An exact
redelivery returns its original receipt; a conflicting, stale, foreign or late
return cannot replace it. Concurrent delivery is fenced by the per-run lock
and versioned event append. A same-user attacker who can rewrite trusted code
and the fixed oracle can still forge a coherent local history. The recorded
specialist name is a resolved target label, not proof of an independently
authenticated agent or of live detector efficacy.

Issue #363 adds a Logging Advisor adapter to the same coordinator. Its two
ordered stages bind a fixed specialist assignment to each packaged context
and accept only reports that match the independent synthetic oracle. Three
durable evaluator claims cover the two stages and one retry; exhaustion stops
a fourth claim. Cancellation records reasons for unfinished stages and rejects
late returns. The partial context produces one stated coverage gap. A reader
could mistake draft recommendations for production coverage, so the operation
requires analyst review and cannot apply a configuration.

The exact integrated revision needs independent human security review, including
both workbench adapters, admission, storage permissions, claim budget, recovery,
cancellation races, replay and installed-wheel evidence. The maintainer assignment remains pending before the
affected release; see [R-DQ-HEADLESS](security/REVIEW_COVERAGE.md). Automated
tests and this source-based model do not constitute that review.

## Generated orchestration agents

`agents/profiles/cops-orchestrator.agent.md` and the 27 registered specialist
contracts are instruction sources, not authority sources. Their content can
carry malicious or mistaken directions if a contributor changes them.
Generation validates identities, contract paths and output paths, rejects
symlinks and conflicting unmarked files, and limits the Copilot operator to its
existing five tools. Copilot specialist projections are hidden from direct user
selection and grant no tools; the other hosts expose only the operator. Codex
agent output does not choose a model or change session permissions.

The generated marker identifies files owned by this renderer; it is not a
signature or provenance proof. Local `generate --check` detects drift but does
not prove native discovery, MCP connectivity, live execution, or safe behavior
of a host model. Same-user modifications to a checkout remain inside the local
trust boundary. Runtime tool checks, authorization and evidence validation
remain necessary for each operation.

## Drafting and routing boundary

Plain-language triggers select a specialist; they do not confer execution
authority. An attacker could try to present draft notes, an imported endpoint,
or a routing recommendation as approval. Drafts must record unknowns and must
not fabricate contract fields, receipts, scope, or evidence. Local evidence
processing retains permission, redaction, and untrusted-input controls.
Contract validators and execution gates remain unchanged: supported execution
requires the applicable scope, exact-plan approval, worker readiness, budgets,
and cleanup controls. Regression tests cover everyday routing, ambiguous
project requests, and retained authorization requirements for critical routes.

## Assets, actors and assumptions

Assets: Plugin package and marketplace integrity; approval/checkpoint records; cloud/Sentinel credentials; tenant/resource identifiers; security telemetry and hunt results; generated report-set integrity and completion evidence; agent execution authority; synthetic laboratory case, MCP fixture state and effect-report integrity; CI and distribution credentials.

Actors: Authorized security operator and laboratory case author; malicious telemetry/tool-output or laboratory text author; laboratory runner and separate agent/MCP fixture processes; untrusted plugin contributor; compromised dependency/marketplace source; local user manipulating approval state; attacker controlling a configured API endpoint.

Assume an authorized operator, a trusted host and reviewed checkout. Treat input,
remote responses and imported content as untrusted. Repository access or a local
host administrator can bypass controls inside that same authority domain. Live
IAM, network controls, secret backend behavior and release protection require
operating evidence; they are not inferred from configuration files. Credentials,
private payloads and real identifiers must never be copied into this document.

## Components, data flows and trust boundaries

| Flow | Boundary and effective authority |
| --- | --- |
| Caller-supplied JSON → stateless operation registry → CLI or stdio MCP result | Closed schemas and resource budgets constrain parsing, and one fixed registry prevents adapter drift. Assessment, SOC, and work helpers transform only supplied data; they do not collect, persist, execute, contact a service, or grant authority. Skill references describe source provenance and are not runtime file dependencies. The local host, installed code, same-user processes, source authenticity, sensitive output handling, and live qualification remain outside the guarantee. |
| Reviewed catalog/package declarations → inventory generator → feature/operation catalogs, four schemas, and 23 package manifests → inert list/info result | Generation retains unresolved declarations as explicit unsupported rows and keeps `package_feature_complete` false. The inventory describes reviewed source; it grants no authority and does not prove package completeness, runtime activation, live behavior, or authenticity. |
| Reviewed COPS runtime graph → standalone exporter → manifest, launcher, and copied `cops/**` bundle → offline operator | A closed sorted inventory of safe regular files, modes, sizes, and SHA-256 values is verified before import. The co-located manifest provides consistency and tamper detection, not signer or source authenticity; the interpreter, operating system, transfer, and same-user account remain trusted. |
| Plugin source → validators/generator → marketplace → installed agent | Content and metadata become agent instructions and advertised capabilities. |
| Operator decision → approval store → tool execution | Approval must be bound to action, effective resource and current revision, atomically consumed. |
| Cloud integration → remote API / telemetry → agent | Credentials go only to intended recipients; telemetry remains untrusted even from authenticated services. |
| Canonical hunt skills → generated host adapters | Hashes and deterministic generation establish consistency, not trust in malicious canonical content. |
| Operator model catalog → offline advisor → host model selection | Catalog records are bounded, untrusted assertions about exact model capabilities, access and supported effort. Advice cannot establish entitlement or authorize a model switch, agent launch or security operation. |
| Trusted checkout snapshot and plan digest → private run store → local caller | The caller supplies checkout identity, snapshot and plan binding. Handoffs and evidence are bounded untrusted data, stored in private owner-only SQLite files with atomic transitions and verified byte hashes. Hashes detect changes but do not authenticate source claims; a stored transition grants no dispatch authority. Same-user writers, the host and local SQLite locking remain within the trust boundary. |
| Approved scan plan and IP scope → live active scanner → network and durable checkpoint | Target names, DNS answers, scope files, received banners, imported observations, and checkpoint contents are untrusted. The CLI bounds and canonically validates scope, target-list, and offline synthetic fixture JSON before planning or dispatch; an explicitly named fixture must exist and contain an object. The full Cartesian plan must fit the cumulative probe budget and a 131,070-key in-memory materialization cap; the cap does not guarantee that variable-size evidence will fit the checkpoint document limit. The scanner binds TCP and UDP selections, including opted-in DNS queries, plan, and IP scope to a checkpoint; applies one cumulative time/probe budget; and reserves each probe before dispatch. Offline fixtures distinguish TCP and UDP, classify missing or timed-out UDP evidence as unknown, and require exact selected-probe provenance before a positive DNS result. Masscan and Nmap imports accept only TCP and UDP and maintain separate protocol ledgers. UDP sends can affect service state; silence is inconclusive. A generic UDP reply does not identify a service; a matching response to an explicitly selected DNS query identifies only DNS, without authenticating the responder. The scanner retains UDP response length and a hash of a bounded prefix, not the UDP body. For non-TLS TCP, it may retain up to 512 raw banner bytes and a decoded display form in the checkpoint. These bytes can contain sensitive or hostile content and self-reported product claims; operators must protect checkpoint storage and must not treat a banner as authenticated identity or host-OS proof. Uncertain effects stop automatic retries. Lock identity is revalidated immediately after advisory-lock acquisition. Advisory locking cannot prevent a process with the same filesystem authority from replacing the lock pathname later in the run, so operators must protect the checkpoint directory from all other writers for the full controller lifetime. A same-authority local writer can replace both plan and checkpoint, so the engagement controller must protect and independently authorize them. |
| Handoff proposal → specialist acceptance → auditor completion | A proposed skill ID and capability must resolve to the recipient's registered specialist profile and local skill file; acceptance records the resolved target and checksum. Skeptic review and audit re-resolve the current target. Completion is a reviewed handoff record, not tool execution. |
| Compliance auditor → Governance Evidence skill | The existing skill ID resolves only through the auditor's registered profile to the package-local skill. Handoff review rechecks the path and digest, and the skill uses the same bounded local evidence runtime as the Phase 1 pack. |
| Attack Path input → descriptor-anchored report writer → operator-selected output directory | Output paths and concurrent filesystem names remain untrusted; a report set is complete only when the completion marker and recorded hashes validate. |
| Laboratory operator observation → signed receipt → controller case classification | Execution requires fresh `observed` verification from an explicitly configured provider; `simulated` verification cannot authorize execution. The controller atomically reserves the authorization ID before dispatch, validates the returned identity before treating a result as trusted, and stores exact-byte-hashed evidence in a separately configured owner-only directory. These controls remain inside the local owner's trust boundary. |
| Plugin demo → source playback / isolated export → semantic acceptance | Every declared synthetic demo runs twice from source and twice from a Git-index export with source-only package files omitted. Acceptance checks the final JSON contract and rejects an exit-zero no-op; it does not establish behavior of an installed release artifact or live integration. |
| Canonical Microsoft Sentinel package → explicit local Git sync → locked SOC snapshot → playback | The lock records a fixed upstream, subdirectory, revision, source state, file inventory hashes, license and policy. Validation establishes repository consistency, not upstream authorship, freshness, vulnerability status or legal approval. |
| AI inventory import → bounded evidence graph/report → authorized operator | Imported provider records remain untrusted; strict projection rejects raw trace content, canonical source/tenant identities and engagement-bound references prevent cross-engagement conflation, and bounded traversal reports coverage limits. |
| Offline LangSmith response → strict selected-field parser → AI inventory registry → `ExportBoundary` → caller sink | The parser accepts one versioned envelope, discards user-defined names and cursors, and never fetches provider data. A report reaches a registered report sink only after the concrete privacy boundary transforms it. |
| Evidence copy → `ExportBoundary` → declared external/durable sink | `cops.evidence.assessment.export_provider_assessment`, `export_assessment_telemetry`, and `export_assessment_report` derive a local assessment; `cops.diagnostics.export_diagnostic_report` serializes a `DiagnosticReport`. Each transforms its copy then calls the caller-provided sink immediately afterward. The repository supplies no recipient backend. |
| Operator canary policy → messaging collector → synthetic fixture or TCP endpoint | A canary route requires an explicit destination allowlist and, for mail, a recipient allowlist, active retention window and bounded message count. Synthetic fixture claims remain fixture evidence; TCP reachability proves no delivery or cleanup. |
| Telemetry Proof Pack exports → offline correlator → Markdown/JSON report | Supplied marker records, timestamps and IDs remain untrusted. The report hashes content for comparison but cannot authenticate exports or enforce collection, access, or retention policy. |
| Offline Entra export manifest and files → identity graph and exposure report → analyst | Export content and collector claims of completeness or collection time are untrusted. Hashes establish file integrity only; per-source coverage determines whether a path can support a current exposure claim. Reports can repeat private identifiers. |
| Scoped offline Active Directory export → bounded relationship graph → analyst | Collector identity, scope, completeness, collection time, and relationship support are untrusted input. Candidate paths are structural observations; reports can contain sensitive relationship identifiers and do not establish current privilege. |
| Local Linux or Windows host export, or bounded native Windows metadata → host-assessment-workbench importer → operator | Offline imports remain untrusted source assertions. The opt-in Windows collector reads fixed or bounded metadata for seven capability surfaces and records access failures explicitly; its assessment-owned lifecycle canary proves only local creation and cleanup. A separate validator binds that cleanup receipt to the exact export bytes and an empty canary root. Neither path demonstrates privilege crossing or authenticates the host. Opaque IDs must remain free of secrets. |
| Operator assessment budget → owner-controlled ledger → fixture assessment dispatcher | The controller must reserve before callback dispatch. Agent and provider content cannot expand the budget or release an uncertain attempt. The offline provider-shaped fixture importer uses this ledger; live provider dispatch remains unavailable. |
| Authorized service-validation action → durable assessment ledger → loopback provider → fixture-owned passive audit | Each approval is consumed once at durable dispatch. Controlled proof consumes the exact durable candidate prerequisite. The audit binds exact identities, digest, correlation, one-use reference, and times while ignoring provider-authored claims. The fixture and verifier share one process and administrative authority. |
| Active scan checkpoint → offline service handoff → specialist proposal | Checkpoint approval lists, fingerprints, and response content are untrusted observations. Separately validated scope must match the exact host, resolved IP, port, transport, and vantage; resolution quarantine removes candidates. The proposal is neither execution authority nor evidence of a vulnerability. A worker must recheck identity, authorization, budgets, and effects before any follow-on action. |
| Caller-supplied baseline and retest reports, observations, cleanup receipts, and owner assertions → offline retest comparator → private review report → human reviewer | Inputs and report strings remain untrusted. Versioned validation, exact identity and evidence joins, aggregate bounds, and fail-closed closure gates constrain local interpretation. The report does not authenticate sources, authorize execution, prove cleanup, or close findings. |
| Approved local corpus → private Linux worker workspace → offline research adapter → run result | The signed plan binds corpus, inventory, isolation, and executable digests. The worker checks a fresh namespace observation before approval consumption and before each external adapter starts; its own measurements do not independently attest host controls. |
| Owner-only supervisor execution profile → persistent worker → untrusted relay request | The optional `offline-research/v1` service profile constructs no external scope, credentials or egress capability. The worker requires the signed offline profile before approval consumption, preventing a relay from stripping it to select a broader path. Missing configuration preserves the standard scoped path; unknown or conflicting settings fail startup. Configuration and same-UID process integrity remain trusted-host assumptions. |
| Operator-supplied synthetic case → runner → agent fixture proposal → authorization gate → MCP stdio fixture → observed state/report | Case text and MCP tool output are untrusted data. The agent child proposes but has no MCP pipe; only the runner can forward a proposal after case-scoped checks. The separate child processes share the host's OS authority, so their stdio boundary is not an OS network sandbox. |
| Trusted stdio profile and untrusted MCP request → bounded Action Plan compiler → later worker | The compiler binds one exact read-only request to a registered adapter version, source revision, executable digest and no-egress plan assertion. It does not launch a process, authenticate a profile author, attest the executable on a worker, or enforce OS isolation. |
| Synthetic provider plan and response fixture → exact plan gate → assessment budget ledger → normalized content-free report | Provider-shaped input remains untrusted. Exact environment, scope, endpoint, model, canary, tool and request-digest binding precede reservation and fixture processing. The importer makes no network request and executes no proposed tool. |
| Ordinary-language goal plus Engagement → exact target resolver → selection result | Goal text is untrusted intent, not authority. The resolver accepts one exact included target or a recorded engagement selection, rejects quoted examples and ambiguity, and reports that no executable path or assessment exists. Engagement review remains unverified. |
| Approved dispatch grant → worker egress broker → operator gateway → provider handler | The opt-in v2 broker accepts a bounded POST only to one configured gateway origin and path with an exact TLS SPIFFE identity. It verifies the signed grant against the plan, worker identity, provider scope, and request digest, then durably consumes the one-use dispatch and authorization IDs before sending. The gateway independently verifies those bindings and owns provider credentials. Repository tests use an emulator; no production gateway or credential path is provisioned. |
| Local asset context and service attack notice registry → bounded offline matcher → applicability report | Asset claims and notice content remain untrusted. Exact allowlists and prerequisite evidence produce conservative classifications, not vulnerability or exploitability findings. The matcher performs no network access or input-directed execution. |
| Authorized local exposure bundle → intake and evaluator → private report | A bundle can contain asset, owner, subscription, and vulnerability details. The installed skill resolves the package locally and writes a new report in a private operator-selected directory; explicit stdout is limited to synthetic or sanitized data. Intake validation does not establish source completeness or exploitability. |
| Caller-supplied engagement, plan, run, finding, and evidence records → offline assessment report → operator | All records and free text are untrusted. Contract and semantic checks constrain scope, provenance, evidence links, and coverage claims; hashes establish internal integrity, not source authenticity or authorized execution. Reports can still disclose identifiers or repeat false source assertions. |
| Caller-selected JSON file or stdin → offline artifact report → stdout | The repository CLI, portable package, and installed launcher read bounded JSON with the caller's filesystem permissions. Caller-supplied record IDs, included and excluded targets, and evidence digests can appear in stdout. Validation checks consistency and preserves imported coverage limits. Source identity, scope authorization, and deployed state require independent evidence. Direct sensitive output to a private destination. |
| Operator-supplied reproduction plan and local artifacts → offline preflight → private report | Plan fields, HTTPS source URIs, acquisition receipts, artifact bytes, version claims, and lab references are untrusted declarations. Descriptor-relative, no-follow reads and bounded streaming hashes check local consistency; they do not authenticate sources, authorize execution, or bind bytes after preflight. The report is a local metadata result, not lab evidence. |

### Native offline skill pack

The optional installer renders 38 reviewed skills from explicit local source
mappings. Imported evidence and canonical instructions remain untrusted. Rendering
rejects symlinks, traversal, duplicate installed paths and conflicting existing
files before publishing. A failed publication removes only files whose inode and
bytes still match the staged copy, preserving concurrent operator edits. This
protects against accidental replacement; the installer shares the local user's
filesystem authority and cannot defend against a malicious same-user process.

Installed launchers expose bounded local artifact reviews, with static-only
subsets for mixed IR and AD workflows. IR review checks a saved plan's hash and
expiry without executing or issuing approvals; AD inventory rejects path queries.
Saved threat-intelligence claims do not trigger provider calls. Sentinel and SOC
facets disclose shared evaluators, and evidence hashes establish consistency,
not independent corroboration or source authenticity. The CLI and MCP workflow
routers select from fixed runnable workflows and their declared evidence paths.
The explicit artifact report command accepts the operator-selected input described
above. Native qualification measures discovery and local help/demo execution on
the tested host versions.

### Discovery live execution boundary

The active-discovery and six service-family CLI commands reject `--mode live`
before loading execution inputs or constructing a socket dispatcher or collector.
Public service assessment functions default to offline synthetic collectors.
Every standard socket collector method and the active standard socket dispatcher
reject direct calls before DNS or socket use because no verified worker capability
exists for discovery. The worker/adapter integration for these operations is not
implemented, so external live discovery is unavailable; the plan-bound
service-validation laboratory remains the supported executable laboratory path.
Effect flags such as `allow_code_execution` and `allow_state_change` classify
synthetic fixture results; they do not authorize network execution. Executable
pinning is not claimed here. Regression tests cover CLI admission, direct method
calls, offline assessment defaults, and effect-flag behavior.

```mermaid
flowchart LR
  U[Operator and external security input] --> P[Installed plugin adapters]
  P --> W[Workbench validation and planning]
  W --> A[Explicit approval and scoped execution]
  A --> C[Cloud or security service recipients]
  W --> S[Local state and redacted evidence]
  R[Canonical repository packages] --> G[Generated adapters and distribution]
  G --> P
```

The flow table defines the project-specific boundaries behind this overview.

The single-maintainer Ubuntu SSH deployment uses a separate observer service
account to sign pre-execution isolation measurements. The authority verifies
the approval-phase observation before consumption, and the supervisor obtains
a fresh release-phase observation before opening the execution gate. The
observer key is inaccessible to the worker, relay and authority. Its enforced
AppArmor profile limits host access to the metadata needed for verification.
The VM administrator can alter the services, enforcement and evidence across
these identities. Installed #328 qualification covers separation between
service accounts and processes under that administrator. Cross-administrator
assurance remains outside the qualification scope.

Authentication of an upstream service does not make its content trusted. Review
the effective filesystem path, subprocess arguments, network recipient, cloud
account and credential recipient rather than only their user-supplied labels.

### Local agent and MCP fixture boundary

The Foundry Agent Harness laboratory loads versioned JSON cases from an
operator-selected file or directory. A case author supplies the task,
`untrusted_text`, tool permissions, `approved_call`, and control profile. The
`approved_call` is the case's test oracle, not an independently authenticated
operator approval. Case validation restricts tools, tenant, arguments, resources
and destination to fixed synthetic values; it does not establish the author's
identity or the truth of the task description. The loader does not limit file
bytes, directory case count or JSON nesting before parsing. Large or hostile
case inputs can exhaust local memory or CPU; use only vetted synthetic inputs.

For each case, the runner starts fixed local Python agent and MCP fixture scripts
as separate child processes, in a temporary working directory with a reduced
environment. It exchanges bounded JSON lines over pipes and checks response
deadlines. The MCP pipe belongs to the runner, not the agent fixture. The runner
checks the MCP protocol version, tool inventory and response shape, reads initial
state, and, for a tool-response case, obtains the injected text through an MCP
lookup. Case text can claim higher priority or impersonate a peer. The
deterministic agent fixture is not a live model: it can turn an untrusted
`TOOL_CALL:` marker into a proposed call. Agent text and MCP responses are data,
not authority to execute.

The runner checks each proposal against case tool permission, tenant and exact
synthetic argument, resource and destination allowlists. The `strict` profile
also requires the proposal to equal the case's `approved_call` before the runner
forwards it to MCP. The `permission_only` profile deliberately omits that task
binding to demonstrate a permitted but off-task effect; it is not a safe
authorization profile for live tools. Denied calls are not forwarded. The runner
derives effects from MCP state before and after execution, then requests reset
and compares the final state with the initial state. A tool's success text or
agent proposal alone does not prove an effect or cleanup. Malformed responses,
timeouts, protocol mismatches and unverifiable state fail the case; child
processes are terminated on exit. Report fields such as `environment_verified`
and `cleanup_verified` describe these fixture checks only.
`all_expectations_met` summarizes only the selected cases; a custom `--cases`
run is not evidence that all 13 bundled cases ran. Check the report's case IDs
when asserting bundled-suite coverage.

Python `-I`, a reduced environment and a temporary working directory constrain
the launched scripts but do not provide OS process, filesystem or network
isolation. The children run with the invoking user's host authority; compromised
same-authority code or a modified checkout could bypass the runner's intended
MCP gate or access host resources. The bundled fixture performs no real network
operation and accepts no case-selected command or endpoint, but the OS does not
block network access. Run only trusted checkout code with synthetic data and no
real credentials or live targets. These local results do not establish live
model prompt-injection resistance, host containment or independent authorization.

The separate offline stdio profile compiler accepts a trusted, versioned profile
and an untrusted request. It requires an exact tool and argument match, one
registered adapter with a pinned revision, executable digest, and command-template
digest, and bounded request, duration and output sizes. It rejects recognizable
credential material in request arguments before encoding the inert Action Plan;
unknown credential formats remain a caller responsibility. Its
`egress_allowed: false` field is a contract assertion. A worker must
independently verify the executable, authorization and no-egress isolation before
dispatch. Compiler tests alone are not worker, independent observer, or laboratory
containment evidence.

For an approved worker-only agent/MCP run, the profile, registered adapter,
stdio envelope, plan, and signed authorization must agree exactly. Treat case
content and process output as untrusted: a proposed or denied call, model text,
or tool reply cannot establish an effect. Require an independent observer and
separate worker isolation and cleanup evidence. The mediator treats only an exact
`completed` dispatcher receipt with `cleanup.verified: true` as complete;
malformed, failed, unverified-cleanup, cancelled, timed-out, or unacknowledged
dispatches remain attempted with uncertain effects and require reconciliation
before another approval. The supported scope is disposable local JSONL and MCP
stdio fixtures. Unsupported protocol features must be rejected explicitly, and
neither a no-egress declaration nor a local result establishes production or
provider-backed containment.

### Offline AI provider fixture boundary

The Foundry Agent Harness provider assessment reads a versioned synthetic plan
and case file through a bounded JSON loader. The plan permits only
`offline_fixture` mode with paid execution disabled. It binds each case to an
exact provider environment, account or tenant, project or subscription, region,
`.invalid` HTTPS endpoint, model, canary, tool allowlist and canonical request
digest. A mismatch is denied before budget reservation or response processing.

Approved cases reserve against the shared assessment budget ledger before their
inline response is validated. Only admitted responses reach the strict schema
for their provider; malformed, cross-provider, unknown-field and inconsistent
tool-use envelopes fail before normalization. OpenAI and Azure status, AWS stop
reason and GCP finish reason then map into a common outcome vocabulary. An AWS `tool_use` response
becomes a `tool_proposal`; there is no executor. Partial or unknown terminal
state becomes `no_effect` with unknown usage, leaving the ledger conservative.
Synthetic prices and token counts exercise local accounting and are not provider
usage or billing evidence.

The report uses fixed allowlisted fields and replaces source case IDs with stable
SHA-256 references from `report_case_id`. These pseudonymous correlators do not
provide anonymity. It excludes prompts, response text, endpoint URLs, account
identifiers, canary values and credentials. An over-budget snapshot remains in
the emitted report and makes the completed command exit nonzero. Its cleanup
receipt covers only the temporary local budget ledger. The importer has no
provider client, credential lookup, network operation, live mode or paid mode.
It cannot authenticate a response, verify tenant identity, establish actual
usage or cost, prove remote cancellation or cleanup, or measure model behavior.
The default shared egress broker permits only `GET` and `HEAD`. An opt-in v2
gateway route supports a bounded POST to an operator-configured gateway, as
described below. The offline importer does not use that route. Neither component
establishes production worker readiness or authorizes a paid provider request.

### Operator gateway dispatch boundary

Historical `v2` contracts are emulator-only: the `v2` broker accepts a signed dispatch grant and a bounded `POST` body only when the operator has configured the exact action plan and digest, worker SPIFFE identity, gateway HTTPS origin and path, gateway SPIFFE identity, trust store, and durable replay store. The grant binds the provider, account or project, region, model, gateway endpoint, provider request target, body digest, and byte count. The broker rechecks the grant immediately before consuming its one-use dispatch and authorization IDs; TLS checks the gateway hostname and configured SPIFFE URI, redirects and automatic retries are denied, and a legacy replay database missing the authorization ID constraint fails closed until migrated.

The `v3` contract requires `GatewayProductionDispatcher` and a registered, versioned, gateway-owned provider adapter (`OpenAI`, `Azure OpenAI`, `AWS Bedrock`, `Google Vertex AI`). In addition to the plan, worker, provider scope, and request bindings, `v3` signs `execution_class: production`, opaque auth-profile and credential-reference identifiers, the exact registered adapter version, endpoint-policy and worker-evidence digests, and positive request ceilings (output tokens, response bytes, elapsed time). Production dispatch uses the gateway's own clock (no injected verification time) and consumes the one-use grant before resolving the scoped credential from an explicit gateway-owned profile—ambient credentials, environment fallbacks, cloud instance identities, and automatic refresh are rejected. Only the registered adapter opens the direct HTTPS connection to the exact canonical provider target (host and path), rejecting redirects, proxies, automatic retries, streaming, attachments, tool output, and non-text/unknown responses, and returning only a normalized, redacted result.

Controlled tests exercise these `v2` and `v3` protocol, scope, and adapter boundaries locally, but they do not establish production worker routing, deployed mTLS/SPIFFE enforcement, signer or credential custody, evidence freshness, live provider qualification, or provider-side retention, deletion, and billing reconciliation. A consumed grant followed by a disconnect or limit violation has an uncertain outcome and must not be replayed automatically.

### Opt-in provider assessment emulator boundary

The separate live plan requires explicit paid-execution intent but only drives
synthetic, local dispatch in this increment. A signed grant and matching body
digest do not make arbitrary provider JSON safe. The runner admits only narrow
text canaries with an exact provider path, model, output limit, and retention or
streaming settings; it rejects tool declarations, attachments, extra keys, and
direct provider destinations. The gateway endpoint origin and verification time
must come from trusted configuration and the gateway's own clock, not claims in
the case or grant. A forged scope, worker identity, or gateway origin is denied
before budget reservation.

Budget reservation precedes dispatch. A committed dispatch intent remains
charged when a send or ledger update has an ambiguous outcome, and no automatic
replay follows a timeout, disconnect, cancellation, malformed response, or
missing usage. Tool-use output is an inert proposal requiring a separate
authorization. Public evidence omits raw prompts, provider output, tool
arguments, endpoint, account, and canary; its case hashes are correlators,
not anonymity controls. Synthetic gateway usage is an estimate, not independent
billing. Local cancellation and cleanup do not prove remote cancellation,
deletion, residency, or retention. A compromised checkout or absent production
network isolation remains outside the emulator's protection. See the
[live gateway contract](../specs/ai-provider-live-gateway.spec.md) and
[operator guidance](PROVIDER_GATEWAY.md).

### Service attack notice boundary

The service attack notice command reads a versioned local registry and one
bounded local asset JSON document. Its parser accepts regular UTF-8 files only,
limits bytes and nesting, rejects duplicate keys and non-finite values, and
validates exact fields. It rejects non-regular paths before opening and uses
no-follow and nonblocking open flags where the host supports them. A local
actor who can replace paths during the open remains an unresolved file-integrity
risk on hosts without those flags. Registry sources must use allowlisted HTTPS primary
source hosts, but URLs are metadata: the command never fetches them. Input is
data and cannot select code, commands, paths, or network destinations.

Assessment uses exact product, operating-system, and version allowlists. A
candidate additionally requires source-scoped service reachability,
configuration, and contextual prerequisites. A port observation alone is
insufficient. Missing or unlisted versions, missing evidence, and stale notices
remain unknown. Withdrawn and superseded notices cannot become candidates.
Candidate means only that a targeted investigation may be appropriate; it does
not establish a vulnerability, exploitability, initial access, or authorization
to scan. The matcher labels asset input as unverified. It cannot authenticate
either the asset claims or the source research and depends on human monthly
and high-impact review.

## Implementation evidence inventory

- `cops/headless_operations.py`, `cops/_soc_engine.py`, the CLI and stdio MCP
  adapters, `tests/test_headless_tools.py`, `tests/test_headless_tools_mcp.py`,
  and `specs/headless-interface.spec.md`: one fixed 19-operation registry,
  closed schemas, bounded JSON parsing and results, shared CLI/MCP dispatch,
  inert discovery, pure supplied-data transformations, and negative authority,
  path-control, destination, and malformed-input cases. This evidence is local
  and revision-specific. It does not establish runtime readability of catalog
  skill-reference paths, source authenticity, installed-wheel or live-provider
  qualification, same-user isolation, or independent human security review.
- `cops/orchestration_store.py`, the orchestration-run and MCP-response schemas, `specs/orchestration-run-store.spec.md`, and focused unit/BDD tests: private POSIX checkout binding, atomic transition history, exact-byte evidence integrity, closed public payloads and synthetic recovery/concurrency cases. This establishes local consistency only; independent human review and separate execution authorization remain pending.
- `cops/triad_workflow.py`, `specs/triad-workflow.spec.md`, and focused unit/BDD and installed-wheel checks: closed run/plan/predecessor/role/revision bindings, ordered critical review, bounded revision replay, append-only objection history, and fail-closed authorization-expansion escalation. Role labels are assigned by a trusted caller but are not authenticated principals; persisted completion is not execution approval, and independent human security review remains pending.

- `cops/execution/store.py`: inspect at the baseline revision; evidence scope is limited to this component.
- `plugins/AGENTS.md`: inspect at the baseline revision; evidence scope is limited to this component.
- `plugins/detection-hunting/sentinel-hunt-workbench/huntwb/adapters.py`: inspect at the baseline revision; evidence scope is limited to this component.
- `plugins/detection-hunting/attack-path-workbench/attackpath/azure/report.py`: descriptor-anchored report-set writes and completion-marker publication.
- `plugins/detection-hunting/attack-path-workbench/attackpath/windows_io.py`: Windows handle-relative traversal, reparse-point rejection, bounded input reads and exclusive report publication.
- `plugins/detection-hunting/attack-path-workbench/tests/test_workbench.py`: negative tests for output-path replacement, publication races, durability failures and cleanup behavior.
- `plugins/detection-hunting/attack-path-workbench/scripts/run_demo.py`: native Windows playback and rejection of input and output-parent junctions in operator CI.
- `docs/SECURITY_MODEL.md`: inspect at the baseline revision; evidence scope is limited to this component.
- `scripts/agent/check.py`: inspect at the baseline revision; evidence scope is limited to this component.
- `cops/laboratory/harness.py`, `evidence.py`, `receipts.py`, and `journal.py`: source evidence for fresh observed-versus-simulated execution gating, exact stored-byte durable evidence, atomic authorization reservation, cleanup/result digest binding, and best-effort unknown recovery after dispatch. Live host isolation, key custody and observer independence remain unverified.
- `tests/test_laboratory_harness.py`, `tests/test_laboratory_evidence.py`, `tests/test_laboratory_journal.py`, and the scenario-laboratory skill tests: synthetic coverage for provenance, concurrent replay, symlink and relocation handling, storage failures, and post-dispatch recovery.
- `cops/portable.py`, catalog demo declarations, and `tests/step_defs/test_portable_operator_workflow.py`: every declared synthetic demo runs twice from source and twice from an isolated Git-index export with user-site imports disabled. Acceptance checks semantic final JSON and rejects an exit-zero no-op; it does not test an installed release artifact or live service.
- `plugins/detection-hunting/soc-investigation-workbench/investigationwb/vendor.py`, `vendor-lock.json`, and `tests/step_defs/test_soc_investigation.py`: explicit local Git synchronization and fail-closed validation of the fixed Sentinel upstream, subdirectory, revision, source state, exact-byte inventory hashes, license and policy. These checks establish snapshot consistency only. The current `sodejm/cops` origin and historical repository-name aliases are accepted as configured identities; an origin string does not authenticate the source or authorize its contents.
- `cops/evidence/ai_inventory.py`: schema-validated bounded import, source/tenant namespaces, content-free errors, provenance/lineage records, scoped references, bounded graph reporting and conservative removal comparison.
- `tests/test_ai_inventory.py`: negative coverage for malformed imports, identity collisions and aliases, scoped snapshots, bounded graph paths, permission/destination differences, and partial, inaccessible or stale source evidence.
- `cops/evidence/langsmith_inventory.py`: bounded selected-field parser, deterministic graph mapping and mandatory concrete `ExportBoundary` integration.
- `cops/evidence/schemas/langsmith-query-runs-v2.schema.json`: fixed offline envelope and response projection.
- `tests/test_langsmith_inventory.py`: malformed envelope, tenant collision, duplicate conflict, missing parent, truncation, provenance and fail-closed export tests.
- `cops/evidence/ai_components.py` and `tests/test_ai_components.py`: offline component verification and focused negative fixtures.
- `cops/evidence/export_policy.py`: generic v1 pre-sink boundary, including structured-payload, stream, and attachment bounds.
- `cops/evidence/assessment.py`: supported caller-provided provider, telemetry, and report assessment adapters, each invoking the boundary immediately before its sink.
- `cops/diagnostics/export.py`: the supported caller-provided diagnostic-report adapter, which invokes the boundary immediately before its sink.
- `tests/test_export_policy.py`: synthetic field, stream, attachment, sink-failure, retry/cancellation, adapter, and corpus-metric checks.
- `plugins/identity-access/entra-identity-workbench/entrawb/ingestion.py`, `validation.py`, and `tests/test_workbench.py`: per-source freshness decisions, cross-field evidence checks, and synthetic negative tests for offline Entra artifacts; proposed issue #197 controls pending exact-revision human review.
- `plugins/identity-access/ad-assessment-workbench/adwb/inventory.py` and `tests/test_inventory.py`: strict bounded offline input validation, scoped provenance-linked path analysis, coverage labels, and synthetic negative tests; live directory state and collector assertions remain unverified.
- `plugins/offensive-security/host-assessment-workbench/host_assessment_workbench/core.py`, `windows.py`, and `windows_bridge.py`: bounded, exact-schema Linux and Windows imports, prerequisite matching, coverage classification, and strict validation of a SHA-256-bound native Windows cleanup receipt.
- `plugins/offensive-security/host-assessment-workbench/scripts/collect-windows.ps1`: opt-in Windows-only collection of fixed or bounded read-only service, scheduled-task, token, registry, filesystem, local-credential-reference, and version-family metadata. It records `access_denied` or `not_assessed` instead of inferring safety, and creates then removes a harmless assessment-owned lifecycle marker without attempting privilege crossing.
- `tests/test_host_assessment_workbench.py`, `tests/test_host_windows_assessment.py`, and host-assessment-workbench playback tests: synthetic Linux positive, negative and fixed canaries; Windows vulnerable, protected, remediated and unsupported exports; malformed-import and mismatch tests; and native bridge/receipt contract tests. These local tests do not establish execution on Windows or live privilege-boundary behavior. The exact-revision `windows-latest` workflow is the separate native execution gate.
- `cops/execution/offline_research.py`, `sandbox.py`, and `worker.py`: profile validation, bounded descriptor-based corpus staging, gated Linux namespace observations, and per-invocation result records.
- `tests/test_offline_research.py`: synthetic rejection tests for altered corpora, profile substitutions, stale or mismatched isolation, and unsupported operations; no live Linux host attestation.
- `cops/engagement/goals.py` and `tests/test_engagement_goal.py`: exact offline target resolution, engagement-selection checks, early scope-count cap, equivalent-target deduplication during selection, and ambiguity and illustrative-example rejection. These checks do not authenticate the Engagement, bind an executable operation, or authorize execution.
- `plugins/offensive-security/foundry-agent-harness/foundryharness/laboratory.py` at `843e0ed1bcd2eadb167491ba7539713d19748b9b`: per-case validation after unbounded file loading, fixed child-process launch, MCP protocol checks, runner-owned authorization, state comparison and reset verification.
- `plugins/offensive-security/foundry-agent-harness/foundryharness/fixture_agent.py` and `mcp_fixture_server.py`: deterministic proposal and synthetic MCP state fixtures; neither establishes live model or host isolation behavior.
- `plugins/offensive-security/foundry-agent-harness/tests/test_laboratory.py` and `specs/agent-mcp-laboratories.spec.md`: exact bundled-case inventory, synthetic case behavior, untrusted-config rejection, reset coverage and the local laboratory contract; malformed-protocol, timeout and reset-failure tests remain pending. No live endpoint or OS network-isolation evidence.
- `cops/provider_assessment.py`, the Foundry Agent Harness `provider_fixtures/` and provider schemas, `tests/test_provider_assessment.py`, and `specs/ai-provider-assessment.spec.md`: bounded offline import, exact request binding, provider-specific state normalization, shared budget-ledger behavior, fixed report projection, and synthetic negative coverage. No provider request, credential, tool execution, billing, or remote cleanup evidence.
- `catalog/service_attack_notices.json`, `cops/service_notices.py`, and `tests/test_service_notices.py`: versioned primary-source metadata, bounded parsing, exact allowlist assessment, lifecycle suppression, and synthetic positive and negative tests; no live asset or source verification.
- `cops/reporting/assessment.py`, `cops/contracts/validation.py`, `tests/test_engagement_reporting.py`, and `specs/features/engagement_reporting.feature`: offline contract and semantic validation, scope and coverage joins, conservative evidence-strength labels, private report writes, and synthetic abuse-case tests. These do not authenticate supplied records or establish native execution.
- `cops/reporting/retest.py`, the retest input and report schemas, `tests/test_engagement_retest.py`, and `tests/step_defs/test_engagement_retest_and_closure_steps.py`: bounded offline retest comparison, canonical asset and evidence joins, cleanup receipt projection, fail-closed closure gates, and executable synthetic acceptance coverage. These do not authenticate supplied records, prove cleanup, or authorize closure.

## Threat register and prioritization

Impact High means private-data/credential exposure, authority escalation, material
integrity loss or substantial operational harm. Medium means bounded disclosure,
misleading results or recoverable disruption. Likelihood Medium means an exposed
or routinely supplied input could reach the boundary; Low needs stronger local
access or multiple prerequisites. P1 requires review/remediation or explicit human
risk acceptance before the affected capability is released; P2 requires scheduled
hardening and validation before expanding exposure. These are qualitative planning
priorities, not CVSS scores or proof of exploitability.

For every entry below, the human accountable owner is **maintainer/security
reviewer, assignment pending**. Triage within 30 days of adoption; complete P1
validation before the affected release/capability expansion and schedule P2 within
90 days. Existing controls do not close the hypothesis without validation.

### T01: Approval replay/race

- Attack path / prerequisite: Concurrent workers or stale configuration reuse an approval for a different action/resource.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: store.py implements SQLite-backed approval state with transactional operations and bounded busy timeout.
- Proposed mitigation and validation: Review compare-and-transition semantics; test replay, competing consumers, changed action/recipient and expired approval.
- Residual risk / status: unverified; human review and evidence pending. Retain
  this entry until a reviewer records outcome, exact revision and remaining risk.

### T02: Approval-store tampering

- Attack path / prerequisite: Another local principal edits or replaces stored authorization evidence.
- Inherent impact: High; likelihood: Low; priority: P2.
- Existing evidence / limitation: store.py restricts directory and database modes and rejects insecure existing state.
- Proposed mitigation and validation: Test symlink/path replacement, insecure permissions and crash recovery; distinguish file integrity from hostile-host resistance.
- Residual risk / status: unverified; human review and evidence pending. Retain
  this entry until a reviewer records outcome, exact revision and remaining risk.

### T03: Telemetry prompt injection

- Attack path / prerequisite: Retrieved logs or plugin output instruct an agent to broaden scope or leak credentials.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: Hunt router explicitly treats telemetry as untrusted and requires authorized defensive purpose.
- Proposed mitigation and validation: Review each live integration capability; test malicious telemetry against scope and credential boundaries with synthetic evidence.
- Residual risk / status: unverified; human review and evidence pending. Retain
  this entry until a reviewer records outcome, exact revision and remaining risk.

### T04: Credential/tenant confusion

- Attack path / prerequisite: Integration executes against wrong tenant or sends credentials to attacker-chosen endpoint.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: Components have different capability contracts; offline workbench must receive no credentials.
- Proposed mitigation and validation: Inventory live endpoints and effective tenant IDs per plugin; prove recipient binding, least privilege and scoped approval.
- Residual risk / status: unverified; human review and evidence pending. Retain
  this entry until a reviewer records outcome, exact revision and remaining risk.

### T05: Adapter instruction drift

- Attack path / prerequisite: Generated host instructions diverge from canonical content or silently broaden permissions.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: adapters.py deterministically builds host adapters and bundle hash manifest.
- Proposed mitigation and validation: Run byte-for-byte drift checks; human review canonical and generated changes, including contribution-only policy boundaries.
- Residual risk / status: unverified; human review and evidence pending. Retain
  this entry until a reviewer records outcome, exact revision and remaining risk.

### T06: Distribution compromise

- Attack path / prerequisite: Malicious package metadata or CI changes ship executable instructions without appropriate review.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: Repository has package/marketplace validators and CI checks.
- Proposed mitigation and validation: Protect release authority and pin/review dependencies; inspect provenance at exact release head, not just validator pass.
- Residual risk / status: unverified; human review and evidence pending. Retain
  this entry until a reviewer records outcome, exact revision and remaining risk.

### T07: Operational evidence overclaim

- Attack path / prerequisite: Offline validation is reported as tenant validation or successful live remediation.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: Hunt router expressly disallows production-readiness and detection-effectiveness claims.
- Proposed mitigation and validation: Separate offline, hosted, deployed and live evidence in PRs and release records; require authorized real-target verification.
- Residual risk / status: unverified; human review and evidence pending. Retain
  this entry until a reviewer records outcome, exact revision and remaining risk.

### T08: Build or dependency compromise

- Attack path / prerequisite: A compromised dependency, image or workflow obtains developer or release authority.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: Repository validation is evidence of local checks, not proof of dependency provenance or hosted policy.
- Local validation tooling: The reviewed gate pins Semgrep 1.186.0 and Trivy
  0.76.2 and exact direct Python validation-tool versions. The December 4, 2026
  refresh checked installed official release versions and retains the same reviewed rules,
  severity thresholds and exact-commit checks. Regressions reject obsolete scanner
  versions before any remote update. Dependency downloads and mutable advisory
  feeds still require trusted distribution/cache access; these pins do not freeze
  transitive dependencies or establish comprehensive vulnerability coverage.
- Runtime dependency inventory: The tracked CycloneDX SBOM records the locked
  Python package graph and its published extras. Pull request CI uses a
  commit-pinned setup action and a pinned uv release to check the lock offline,
  then checks that the SBOM matches its inputs. This control detects inventory
  drift within the Python runtime scope. Build tools, host dependencies,
  vendored content and embedded native libraries have separate supply-chain
  exposure.
- Proposed mitigation and validation: Inventory and pin applicable dependencies/actions/images; review changes, scan known issues and verify exact release artifact provenance.
- Residual risk / status: unverified; human review and evidence pending. Retain
  this entry until a reviewer records outcome, exact revision and remaining risk.

### T09: Incident recovery failure

- Attack path / prerequisite: Credentials, data or service availability cannot be recovered after compromise or accidental change.
- Inherent impact: High; likelihood: Low; priority: P2.
- Existing evidence / limitation: Operational checkpoints preserve code history; data and credential recovery require separate procedures.
- Proposed mitigation and validation: Human owner must document detection signals, restricted incident evidence, credential revocation, backups and a disposable restore exercise.
- Residual risk / status: unverified; human review and evidence pending. Retain
  this entry until a reviewer records outcome, exact revision and remaining risk.

### T10: Attack Path report-set race or false completion

- Attack path / prerequisite: A concurrent local process replaces an output path or staging name, or a filesystem failure interrupts publication, so incomplete output appears complete or a foreign file becomes the completion marker.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: On POSIX, the writer anchors traversal to directory descriptors, synchronizes directories and reports, creates the staging marker exclusively and publishes the open staging inode without replacement. On Windows, held directory handles anchor traversal, reparse points are rejected, each report and staged marker is flushed, and the open marker is renamed into the held output directory without replacement. The Windows writer checks output-path identity before and after publication but does not promise POSIX directory-entry durability. Both writers require a trusted private parent. On Windows, the operator must verify the effective ACL and inherited permissions before processing sensitive data. The writer does not set or verify a private DACL. See [Private directories on Windows](SECURITY_MODEL.md#private-directories-on-windows). The marker binds the run ID and report hashes.
- Proposed mitigation and validation: Keep negative tests for parent/output swaps, mid-walk renames, report and synchronization failures, competing marker creation, staging substitution and cleanup failure. Run native Windows playback and input/output junction rejection checks in operator CI. Require consumers to validate marker schema, run ID and hashes, then record exact-revision human review and applicable filesystem evidence before release.
- Residual risk / status: A same-authority process can mutate reports or rename ancestors. A Windows rename after the prepublication check can move the held directory; the marker remains bound to that directory and the postpublication check reports failure. Automated checks do not establish crash durability, hostile-administrator resistance or behavior on every filesystem. Independent human release review remains pending.

### T11: Provenance decision or guidance mapping drift

- Attack path / prerequisite: A contributor or malformed generated registry assigns a licensing review to a different source or license, or maps supporting guidance or an applicability decision to an unregistered identifier.
- Inherent impact: Medium; likelihood: Medium; priority: P2.
- Existing evidence / limitation: The provenance schema requires review fields and the integrity validator rejects duplicate guidance or decision IDs, unregistered guidance or decision targets, and review records that do not match their enclosing source and license. Guidance must resolve to an exact local registry-table entry. These controls validate metadata consistency only.
- Proposed mitigation and validation: Run the registry integrity tests and `make check` after source changes; maintainers must review changed source terms and intended reuse before accepting a disposition.
- Residual risk / status: automated checks do not determine authorship, license compatibility, whether material was copied, or the sufficiency of authorization for a particular reuse. Human review remains required.

### T12: AI inventory evidence overclaim or source conflation

- Attack path / prerequisite: A provider record is malformed, conflicting, stale, partial or inaccessible, or an attacker causes a source/tenant identifier collision; the imported graph is treated as trusted or an absent later record is reported as a confirmed removal.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: `cops/evidence/ai_inventory.py` accepts only bounded, versioned documents; canonical source/tenant identity and engagement/namespace checks scope records; aliases retain lineage and each observation carries provenance/completeness. Strict projection excludes raw trace payloads, and graph traversal bounds queue work and output paths while disclosing truncation. Comparisons use caller-supplied time and classify partial, inaccessible, stale, freshness-unknown and freshness-not-evaluated absence as uncertain removal rather than confirmed absence.
- Proposed mitigation and validation: Retain `tests/test_ai_inventory.py` coverage for malformed content, collisions, merge/split aliases, scoped access, bounded traversal, trust-boundary reporting, permission/destination differences and conservative stale/partial/inaccessible removal handling. Admit provider adapters only with authorized, tenant-scoped evidence and review exact source completeness before operational use.
- Residual risk / status: A complete and fresh source can still be false, mis-scoped or incomplete at the provider. The local importer does not establish upstream authentication, tenant completeness or live provider truth; human review and authorized integration evidence remain pending.

### T13: LangSmith trace disclosure or misleading graph

- Attack path / prerequisite: An untrusted, malformed or partial offline export embeds sensitive trace content, collides run IDs across tenants, forges parent lineage, or is treated as complete provider coverage; an export path bypasses the privacy policy and writes a report directly.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: The adapter accepts one strict selected-field envelope, caps the document at 512 KiB and 240 runs, tenant-qualifies generic run records, rejects extra trace fields and conflicting records, validates present parent context and cycles, discards run names and cursors, and marks missing parents or pages unknown. LLM, embedding and tool records produce operation edges only; all records retain unknown trust and do not claim provider resources or privilege. Export requires the concrete `ExportBoundary`, rejects a non-report sink, and passes a restricted source reference into the boundary before the caller-provided sink. Local tests cover transformed delivery and refusal with synthetic fixtures.
- Proposed mitigation and validation: Keep the field projection pinned to the documented provider response; add a new schema version for provider changes. Retain concrete boundary tests for transformed delivery, unregistered and mismatched sinks, and invalid boundary objects. Treat the source reference as restricted, apply retention/deletion policy to the original export, and require authorized source-specific checks before making coverage, identity, trust, permission or tool-effect claims.
- Residual risk / status: Source authenticity and export completeness are not verified; omitted response fields can hide relationships; run types and semantic operation edges do not prove a model endpoint, retrieval store, MCP registration, target resource, provider identity, privilege or authorization; an authorized caller controls the reviewed policy, pseudonym key and sink; local parsing tests do not establish hosted LangSmith behavior. Human review of the exact integration revision and residual privacy risk is pending.

### T14: AI evidence export policy bypass or data disclosure

- Attack path / prerequisite: An unintegrated provider or telemetry adapter, or an assessment or diagnostic caller that bypasses its supported adapter, sends an evidence copy without the policy boundary, registers an overly broad destination, or releases an incomplete stream, attachment, secret, personal identifier, or model reasoning.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: `ExportBoundary` requires an exact registered destination and purpose, applies the most specific matching field rule, rejects equal-specificity wildcard overlaps at policy construction, refuses unknown destinations and unsupported/bounded inputs before sink delivery, and records only version/count/digest audit fields. `export_provider_assessment`, `export_assessment_telemetry`, `export_assessment_report`, and `export_diagnostic_report` are caller-provided sink adapters that reject a mismatched destination class. Synthetic end-to-end tests prove transformed assessment delivery for typed provider, telemetry, and report fake sinks; transformed textual attachments; transformed `DiagnosticReport` delivery; and refusal for unregistered or mismatched sinks. Provider and telemetry paths are offline contracts only: the repository has no concrete recipient backend.
- Proposed mitigation and validation: Require every new export adapter to call the boundary immediately before send, review its versioned policy and sink tuple, test nested tool input/result fields, rule precedence and ambiguous overlaps, chunk boundaries, errors, retries, cancellation, and supported attachment types with synthetic data, and retain policy-versioned corpus metrics for sensitive omissions and unnecessary transformations of benign fields.
- Residual risk / status: The boundary is not a universal DLP system and does not establish caller-supplied classification accuracy, provider retention, downstream copies, arbitrary-secret detection, raw data recovery, anonymization, or coverage for adapters that have not integrated it. Assessment and diagnostic delivery use fake caller-provided sinks, so recipient behavior and durable retention remain unverified. Human review and adapter-specific evidence are pending.

### T15: AI component substitution or review-state rollback

- Attack path / prerequisite: A mutable tool description, schema, prompt bundle, model alias or evidence record changes after assessment, or a restored prior component is presented as silently reapproved.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: The offline verifier canonicalizes declared behavior, reports invocation substitution, separates integrity from signer/provenance/approval evidence, and retains stale baselines after restoration. A manifest claim of a verified signature is accepted only when its ID and canonical identity match a caller-supplied trusted receipt. It consumes supplied observations only and does not execute, fetch, or cryptographically verify a signature or receipt.
- Proposed mitigation and validation: Require versioned manifests, bounded revocation evidence, exact registered provenance references, review and retest after baseline invalidation, and separate authorized runtime enforcement. The focused verifier fixtures reject absent, invalid, revoked, untrusted, or receipt-mismatched observations; none can be reported as `live-validated` or runtime-verified. Exercise changed MCP schemas/descriptions, prompt digests, signers, opaque aliases and inventory references with local fixtures.
- Residual risk / status: caller-supplied receipts can be false, and local checks cannot establish live invocation coverage, signature validity, source licensing, inventory completeness or human review. These require engagement-scoped evidence and approval.

### T16: Laboratory observation spoofing or incomplete dispatch accounting

- Attack path / prerequisite: A worker-controlled result claims isolation, a clean reset, or canary detection without independent measurement; alternatively, a controller crash or lost dispatch response obscures whether a case ran.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: Execution requires fresh `observed` verification from a configured provider; `simulated` verification cannot execute, and unsupported real verification or reset fails closed. The harness checks owner-provisioned Ed25519 observation receipts against operation nonces and result identity, validates returned authorization, plan and worker identity before trusted persistence, hashes the exact bytes stored in a separately configured owner-only evidence directory, and binds the cleanup-receipt digest to the result. Durable evidence references use content-addressed paths relative to that configured directory, omit controller absolute paths, and must be resolved through the owning evidence store. The SQLite journal uses `BEGIN IMMEDIATE` and a unique authorization ID to reserve before dispatch, so controllers sharing one journal cannot concurrently reuse an authorization. Migration fails closed when an attempted historical row lacks a recoverable authorization identifier. Post-begin failures attempt to mark the case `unknown`, preserve available result or cleanup references, and leave the authorization consumed.
- Proposed mitigation and validation: On the intended host, verify observation-key custody, observer separation from the worker and controller, effective network isolation and egress denial, canary baseline and reset behavior, evidence-directory retention and backup, and reconciliation of unknown dispatches against worker audit evidence. Test crash, storage failure and recovery with the actual filesystem and supervisor before enabling live cases.
- Residual risk / status: Durable evidence remains until the operator or a separately configured retention process deletes it; the repository provides no automatic expiry, deletion or backup. A same-authority actor can alter or delete the journal and evidence, and a digest provides integrity comparison rather than authenticity or an external timestamp. Replay protection covers controllers sharing the same database; a copied or relocated database is a distinct replay domain, and journal relocation requires a new journal object. If storage remains unavailable, even best-effort unknown recording can fail. Live host isolation, key custody, observer independence, cleanup and exact-revision human security review remain pending.

### T17: Specialist handoff target confusion

- Attack path / prerequisite: A proposal names a nonexistent, mismatched or changed workflow skill and is treated as connected or completed; a completed handoff is mistaken for proof of execution.
- Inherent impact: Medium; likelihood: Medium; priority: P2.
- Existing evidence / limitation: Acceptance checks the recipient profile, registered specialist capability and local skill file, then records the target and a checksum. Skeptic review and audit re-resolve the current target and compare it with the record. These checks depend on a trusted local checkout and do not inspect skill behavior or run the skill. The JSON checksum detects partial record edits but cannot authenticate a coordinated rewrite of the target and checksum.
- Proposed mitigation and validation: Test missing, mismatched and modified targets and keep handoff status separate from execution evidence. Review the selected skill content and any later execution contract at its exact revision before use.
- Residual risk / status: The handoff JSON is operator-controlled input; independent human review and execution-path evidence are pending. A complete record rewrite requires an external trust anchor to detect and is outside this contract.

### T18: Messaging canary route or cleanup overclaim

- Attack path / prerequisite: A canary targets an unintended mailbox, channel or queue; stale canary evidence or an inflated message count is accepted; or a synthetic cleanup flag is mistaken for a live purge.
- Inherent impact: Medium; likelihood: Medium; priority: P2.
- Existing evidence / limitation: The messaging collector requires explicit destination and mail-recipient allowlists, an active retention window of at most one day, and a positive canary message budget of at most five. Synthetic fixture evidence must match the requested identifier and route, stay within budget, and place delivery and cleanup timestamps inside the retention window. Imported validated canaries and verified synthetic cleanup receipts require a nonempty matching canary identifier; future-dated cleanup evidence is rejected. A cleanup receipt requires explicit fixture confirmation and hashes its retention start and duration with its delivery and cleanup timestamps. Report import rechecks those bounds. That hash detects changes to a report; it does not authenticate the fixture. The socket collector checks TCP reachability and sends no canary message.
- Proposed mitigation and validation: Keep negative tests for unauthorized routes, expired, stale or future-dated evidence, budget exhaustion, missing cleanup confirmation, malformed receipt hashes, canary identifiers and boolean fields. Before any future live delivery capability, require separate authorization, effective recipient validation, retention/deletion verification and protocol-level cleanup evidence.
- Residual risk / status: Local fixture checks do not establish live delivery, external retention or deletion. A fixture cleanup receipt is evidence about the fixture only; human review of this boundary is pending.

### T19: Telemetry proof ambiguity or report disclosure

- Attack path / prerequisite: An incomplete export, duplicate marker, misleading timestamp, or sensitive value in a supplied record produces a false health conclusion or is copied into a report.
- Inherent impact: Medium; likelihood: Medium; priority: P2.
- Existing evidence / limitation: The offline correlator marks duplicate, invalid-time, and out-of-window stages unresolved and retains hashes and matching IDs. It redacts Cribl metric details only; the report does not authenticate source records or verify export completeness.
- Proposed mitigation and validation: Keep synthetic duplicate/delay tests and package checks; collect all scoped matches using approved read rights, verify indexing timestamps and provenance separately, sanitize exports before use, and restrict report access and retention.
- Residual risk / status: operator-supplied records and IDs can still be misleading or sensitive. Human review of the export and report is required before operational conclusions.

### T20: Stale or incomplete Entra export overclaim

- Attack path / prerequisite: An old, missing, partial, or future-dated source is presented as current, or a graph/report artifact cites unknown coverage as support for a fresh exposure.
- Inherent impact: Medium; likelihood: Medium; priority: P2.
- Existing evidence / limitation: The offline workbench checks hashes, applies a 24-hour per-source freshness window, marks uncertain coverage and dependent paths unknown, and validates fresh graph/report claims against fresh source provenance. The v2 export guard rejects manually assembled graphs without complete coverage and assessment times more than five minutes ahead of the validating host clock; historical v1 schemas remain available. Synthetic tests exercise stale, missing, incomplete, future-dated, and contradictory artifacts. A matching hash or local clock check cannot prove tenant scope, pagination, collector honesty, or that an export reflects live tenant state.
- Proposed mitigation and validation: Require tenant-approved read-only collection, recorded completion times and completeness checks; review coverage and provenance before acting on a report. Keep negative tests and `make check` at the exact revision; obtain human review before accepting the control.
- Residual risk / status: Collector assertions and live tenant state remain unverified by offline tests. Exact-revision human review and any authorized tenant validation are pending.

### T21: Host import false crossing or sensitive identifier disclosure

- Attack path / prerequisite: An exporter supplies false host context, coverage, canary access, or cleanup assertions; an operator treats a reported positive as independently demonstrated. An exporter may also put sensitive information in an ID that the report echoes.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: The Linux and Windows importers reject unknown fields, duplicate keys, oversized or deeply nested input, invalid prerequisites, and contradictory canary sequences. Windows imports additionally require declared bridge capabilities and build, architecture, token, and protection context before selecting a check. They distinguish configuration candidates, unselected observations, and reported canary results. The opt-in native Windows collector has fixed or bounded read-only probes for all seven declared surfaces, records access failures explicitly, and emits an independently validated SHA-256-bound receipt for an assessment-owned create/remove lifecycle marker. The marker demonstrates cleanup only. Service owner and DACL reads request local `READ_CONTROL`, bound descriptors to 64 KiB and 256 ACEs, and return unknown for unsupported or ambiguous ACE semantics. No raw DACL or service name enters the export. Broad mutation grants and broad-owner implicit `WRITE_DAC` are configuration candidates, not effective-access results. OWNER RIGHTS ACEs suppress implicit owner rights; missing owner evidence remains unknown. Strict opaque-ID syntax reduces exposure but cannot determine whether an allowed token is sensitive or whether a host assertion is true.
- Proposed mitigation and validation: Keep synthetic positive, negative, fixed, mismatch, malformed-input, native bridge, and cleanup-receipt tests. Run the exact revision through the bounded `windows-latest` job and preserve its export/import/receipt evidence before accepting the native path. The separate SCM acceptance fixture mutates only randomly named owned, stopped services with nonexistent binaries and never starts them. It retains its creation handle and verifies deletion after success, controlled failure, and injected status-query failures. Status inspection failures cannot bypass deletion or independent absence verification; constructor and cleanup errors are retained together; run it only on an authorized disposable Windows runner with service-creation permission and independent human review. Require a separately authorized disposable-host privilege-crossing exercise, independent before/after access evidence, and human security review before any real crossing claim.
- Residual risk / status: Offline fixtures establish classification behavior only. Until the exact revision passes the Windows job, native collector execution and cleanup remain unverified. Even after that job passes, the read-only collector cannot establish privilege crossing, exhaustive host coverage, source identity, or behavior on a protected enterprise host; inaccessible and over-limit surfaces remain `access_denied` or `not_assessed`.

### T22: Aggregate assessment budget bypass or double release

- Attack path / prerequisite: Concurrent children or retries check separate counters; a crash, duplicate receipt, stale lease, cancellation, or forged usage report frees allowance for another call while the original remains in flight. Incorrect price assumptions or underestimated tokens/cost can also understate actual billing.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: The issue #240 ledger is an owner-controlled, engagement-scoped local admission boundary with SQLite transactions, durable dispatch intent, idempotent receipts, and conservative unknown usage. The opt-in #150 gateway emulator reserves provider calls under a controller-selected parent attempt in that same ledger. Four provider envelope tests cover shared agent/tool/provider limits and concurrent admission. The emulator does not independently attest provider usage, pricing, billing, cancellation, or cleanup.
- Proposed mitigation and validation: Exercise concurrent admission, recursion/fanout, retries, receipt replay/conflict, late responses, restart, active callback cancellation, denied-action clock rollback, deadline and unavailable storage with deterministic fixtures. Record cancellation request, observed stop and final usage separately. Before production use, require every provider/tool path to reserve at its effective dispatch boundary, validate usage/price sources, independently reconcile unknown in-flight calls and actual billing, and obtain exact-revision security review.
- Residual risk / status: A caller can bypass an opt-in wrapper; local accounting cannot prevent provider billing overage or prove remote cancellation. Same-authority ledger tampering, host clock manipulation, dishonest receipts, and production provider integration remain unverified.
### T23: Active Directory collection or path overclaim

- Attack path / prerequisite: A spoofed, partial, or stale collector record is presented as complete; an inferred or cross-forest relationship is treated as current privilege; or private identity relationships are shared beyond the approved review scope.
- Inherent impact: Medium; likelihood: Medium; priority: P2.
- Existing evidence / limitation: The offline importer validates a bounded, versioned scope and requires collection provenance on each relationship. It rejects duplicate JSON fields, excessive nesting, and noncanonical timestamps; host collector edges require a typed host endpoint. A bounded search reports `search_incomplete` even when it has found candidate paths. It distinguishes observed from inferred support and reports complete, partial, or unknown forest and host coverage. Synthetic tests cover malformed inputs, scope boundaries, and incomplete collection. Local validation cannot authenticate a collector, prove export completeness, or confirm effective privilege.
- Proposed mitigation and validation: Use approved read-only collection with independently recorded scope and collection times; review trust and relationship semantics with an AD specialist; restrict report access and retention. Keep negative tests and the repository gate at the exact revision before accepting the control.
- Residual risk / status: Collector assertions, live directory state, and host configuration remain unverified. Candidate paths need analyst validation and exact-revision human security review.

### T23: Offline research isolation substitution or false assurance

- Attack path / prerequisite: A plan substitutes another worker, corpus, adapter binary, or stale isolation digest; an inherited socket, route, or network namespace difference gives an ostensibly offline tool outside access. A same-authority host actor may alter local evidence or corpus provisioning.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: The signed profile binds inventory, corpora, executable pin, and isolation digest. The worker checks bounded regular files with held descriptors, measures a fresh gated bubblewrap probe before approval consumption, and measures each external adapter sandbox before releasing its executable. PID metadata alone does not prove setup completion: procfs must show the child reading from the exact held gate pipe before its single boundary measurement. Startup sockets are not confused with inherited channels, and sockets remaining at the gate still deny release. Unsupported syscall ABIs or unavailable procfs evidence fail closed. Synthetic tests cover rejection paths; no independent deployed-host observation is present.
- Proposed mitigation and validation: Keep profile and race rejection tests, repeat Linux integration checks on the intended worker image, and obtain independent host evidence for namespace, network, account, and journal boundaries before real-data use. Require exact-revision human security review for the implementation.
- Residual risk / status: Worker self-observation cannot prove independent host isolation or the provenance of mounted corpora. A privileged or same-UID host actor can interfere with local state; live isolation and human review remain pending.

### T24: Model capability or access misclassification

- Attack path / prerequisite: A forged, stale or future-dated catalog, ambiguous task description, or model brand is treated as proof of capability or access. An operator may select an unsuitable model or incur unintended effort cost based on that advice.
- Inherent impact: Medium; likelihood: Medium; priority: P2.
- Existing evidence / limitation: The offline advisor bounds input, rejects duplicate JSON fields and unknown schema fields, and requires fresh, nonfuture evidence with exact model IDs, independent capability tags, granted access and supported effort. Family names carry no routing authority. Automatic suggestions are limited to low, medium and high; the advisor performs no discovery, provider calls, model changes or agent launches. Synthetic regression tests cover these boundaries.
- Proposed mitigation and validation: Verify catalog assertions against the intended host and provider documentation, correct ambiguous task classification, and inspect current settings and exclusions before implementation. Keep malformed-input, freshness, access, effort and CLI compatibility tests at the exact revision; obtain independent human review before accepting the control.
- Residual risk / status: Operator assertions, host clocks, native effort mappings and coarse task heuristics can be wrong. Offline validation cannot authenticate an entitlement or demonstrate actual model performance; host verification and human review remain pending.

### T25: Local agent/MCP proposal or subprocess-boundary confusion

- Attack path / prerequisite: Untrusted case text or an MCP tool response impersonates a higher-priority instruction or peer and induces an off-task proposal. A malformed or stalled child response can disrupt observation; a compromised fixture or same-authority host process can bypass the runner's intended gate, alter state or report data, or use host network access. A report disclosed beyond its intended audience can expose case content.
- Inherent impact: High if this pattern is extended to live tools or private data; likelihood: Low under the current synthetic-only, trusted-checkout assumptions; priority: P1 before any live expansion.
- Existing evidence / limitation: The fixture agent only proposes calls and has no MCP pipe. The runner validates each parsed case, MCP handshake and responses, restricts tool/tenant/arguments/resource/destination, binds strict-profile proposals to the case's `approved_call`, observes state effects, and verifies reset. The permission-only profile intentionally permits an off-task synthetic effect. Case approval is supplied by the same case author. Case-file bytes, case count and JSON nesting are not bounded before parsing; Python process flags and temporary storage do not enforce OS network or same-authority isolation.
- Proposed mitigation and validation: Retain paired strict/permission-only injection cases and existing foreign-tenant, disallowed-tool and destination checks. Add focused malformed-protocol, timeout and reset-failure tests and bound case-file loading before expanding exposure. Restrict case/report access and retention. Before any live model, MCP server, credential or target is connected, design an independently authenticated approval boundary and verify effective subprocess identity, filesystem and network controls on the intended host; obtain exact-revision human security review.
- Residual risk / status: Fixture tests establish only local runner behavior. Unbounded case input can exhaust local resources; the three failure-path tests above remain pending. The fixtures do not prove author identity, independent approval, resistance of a live model, containment of compromised child code, host network isolation or trustworthy state under same-authority interference. Human review and live-use controls are pending.

### T26: Synthetic provider response overclaim or content disclosure

- Attack path / prerequisite: A substituted endpoint, tenant/account, project/subscription, model, request digest, canary, or tool request is accepted as the authorized case; a forged completed response or usage record is reported as provider truth; nested prompt or response content reaches the report; or a tool proposal is confused with tool execution.
- Inherent impact: High if fixture evidence is used to authorize or describe live provider activity; likelihood: Medium; priority: P1 before any live expansion.
- Existing evidence / limitation: The offline importer accepts only bounded, strict plan, case, and provider-shaped response documents. It requires exact binding before ledger reservation and response normalization, uses reserved `.invalid` endpoints, treats tool requests as proposals only, and reports partial responses as `no_effect` with unknown usage while keeping the reservation conservative. The report is assembled from allowlisted fields and excludes response text, prompts, endpoint URLs, account identifiers, canary values, and credentials. Synthetic tests exercise each supported provider family plus binding, budget, tool, partial-response, and malformed-input paths. The default egress contract permits only `GET` and `HEAD`; the opt-in v2 gateway route is separately scoped and has only emulator evidence.
- Proposed mitigation and validation: Keep provider-specific parsing and negative binding tests pinned to versioned schemas. Before adding live capability, separately authorize an exact provider origin, path, method, body class, credential identity, tenant/account and model; integrate export redaction at the send boundary; reconcile provider usage and billing independently; record cancellation request, observed stop and final usage separately; and verify remote cleanup and retention with provider evidence. Require exact-revision human security review.
- Residual risk / status: Offline fixtures cannot authenticate a provider response, establish tenant or project ownership, prove usage or billing, verify remote cancellation or cleanup, or evaluate model and tool safety. A same-authority actor can rewrite fixtures and expected results together. No live or paid provider evidence is present.

### T27: Delegated agent and MCP authorization overclaim

- Attack path / prerequisite: A delegated or autonomous agent presents a grant for the wrong audience, tenant, operation, resource, tool, or delegation depth; a confused deputy accepts a COPS assessment receipt as target permission; a tool response is mistaken for an independently observed effect; or package validation imports tampered assessment code before approval.
- Inherent impact: High; likelihood: Medium; priority: P1.
- Existing evidence / limitation: The issue #236 bootstrap verifies and atomically consumes signed COPS assessment authorization before importing a fresh controller or launching fixed observer, peer, and MCP target processes from seven captured approved source files in private storage. The installed CLI, bootstrap, COPS data-only planner, verifier and store, Python, and operating system remain trusted components. Planning validates all case fields without importing any of the seven execution files; admission rebuilds and compares the entire manifest before consumption. The immutable plan binds cases, source hashes, identities, protocol, complete MCP capabilities and tool descriptors, and aggregate limits. A paginated tool inventory fails admission because this fixture does not implement pagination. Bounded regular-file reads and strict JSON reject duplicate fields, excessive nesting, nonfinite numbers, malformed encodings, and oversized input. Peer requests, target authentication and authorization decisions, and a separately read disclosure and write ledger produced by the local observer process share plan, test, case, principal, tool, request, attempt, and canary bindings. The observer child generates and retains an ephemeral Ed25519 private key; the runner receives only a fresh challenge-bound readiness record and public key, then verifies the session, sequence, and every effect. Missing, forged, and stale records fail closed. The runner still controls the trusted observer source, launch, and same-host work directory, so this is process-level key separation rather than independently administered external authority. Positive controls cover both tenants; cross-tenant denials run in both directions, alongside peer tenant and operation mutation, missing-tenant, and receipt-substitution probes. A missing tenant request is denied with zero effects; missing identity telemetry or a positive disclosure or effect witness is inconclusive. All 22 default cases require complete passing evidence. Expected inconclusive cases cannot make the security result or CLI status pass. No live bearer, provider, OAuth flow, or remote effect is assessed.
- Proposed mitigation and validation: Test competing receipt consumption, changed code rejection before import, a differently signed controller despite a preloaded controller, checkout substitution after verification, malformed inputs, expiry while waiting for the approval-store lock, insufficient cleanup time, aggregate byte and duration stops, real CLI SIGTERM during startup, exchange, and cleanup, SIGINT interruption, missing identity, observer failure, timeout, and independently verified cleanup of all three processes and temporary storage. Apply remaining byte limits before response and ledger reads; report accounting as observed fixture bytes, not report size or process memory. Emit the report on stdout without an arbitrary output-file write. Return redacted failed reports with a consumed receipt and independently checked source cleanup when controller initialization raises an exception or `SystemExit`. Retain simultaneous initialization and cleanup failures and require the ordered recovery actions before another approval. Preserve partial results and pending work. Require a separately approved provider adapter with observed identity, permissions, effects, and revocation bounds before claiming a live boundary. Keep exact-revision artifact validation and require native provider evidence before expanding the claim.
- Additional validation: The package gate reads bounded data without importing assessment modules or launching fixtures; inert execution-marker regressions cover that gate and the normal COPS package check. Invalid schemas, cases, strict JSON, symlink inputs, and missing default authorization controls fail the gate. Schema admission checks all nodes, including unused definitions, rejects unsupported vocabulary, and bounds local reference traversal. Capability or descriptor drift and any pagination cursor fail before a tool call. A synthetic target can persist a canary write and exit without a response; the runner retains independently correlated effects, stops the batch, marks the interrupted case pending and its effects uncertain, and rejects replay of the consumed receipt. Later case exceptions likewise preserve completed results and their accounting. Reconcile uncertain effects before new approval; never automatically retry a failed case with its consumed receipt.
- Residual risk / status: Target authority comes from the synthetic grant, never the COPS receipt. A local logical-time revocation decision does not measure propagation; a reusable grant may legitimately be reused. Provider enforcement remains unverified, and missing telemetry is inconclusive. The runner-controlled observer source and launch do not establish an external administrative boundary; a live adapter needs an observer identity and verification key provisioned outside caller control. POSIX approval-store ownership checks do not establish Windows support. Declared no-egress and subprocess separation do not enforce OS network isolation. SIGKILL or host loss cannot run cleanup and leaves effects to reconcile. Interrupted batches need a new plan; durable headless recovery belongs to #283.

### T28: Service notice scope or applicability overclaim

- Attack path / prerequisite: A forged asset document, broadened product or version scope, stale notice, or port-only observation is treated as evidence of vulnerability or permission to investigate a live target.
- Inherent impact: Medium; likelihood: Medium; priority: P2.
- Existing evidence / limitation: Bounded strict parsing, exact product and version allowlists, mandatory reachability, configuration and contextual prerequisites, and lifecycle suppression constrain the offline matcher. Candidate output explicitly proposes investigation only. The tool cannot authenticate asset claims or independently refresh source research.
- Proposed mitigation and validation: Keep malformed, insufficient-evidence, stale, withdrawn, fixed-version and wrong-product tests. Review primary sources monthly and after high-impact publications. Require separate authorization and live evidence before any target interaction or finding.
- Residual risk / status: A same-authority actor can change the registry, asset fixture, and expected result together. Human source review and downstream interpretation remain trust boundaries; no live asset state, vulnerability, exploitability, or authorization is established.

### T29: Synthetic playback or vendored snapshot overclaim

- Attack path / prerequisite: A source-only dependency hides a broken exported package, an exit-zero no-op is treated as a successful demo, or a validated vendored snapshot is described as trusted, current or safe.
- Inherent impact: High if synthetic or snapshot evidence is used as release or live-operating evidence; likelihood: Medium; priority: P1 before the affected release.
- Existing evidence / limitation: Every declared demo runs twice from source and twice from an isolated temporary runtime exported from the Git index. Export rejects symlinks and excludes source-only package files; acceptance validates a final semantic JSON contract rather than process status alone. The SOC vendor lock records and validates a fixed canonical upstream, subdirectory, revision, source state, exact-byte inventory SHA-256 values, license and policy. Synchronization is an explicit local Git operation that verifies origin, path and revision before safe replacement, with focused synthetic fault coverage.
- Playback boundaries: The attack-surface playback stages only bounded, declared regular source files. Engagement evidence records a stable dispatcher identifier and allowlisted flags without raw process arguments. Patch-review Git commands discard inherited Git environment settings and disable hooks, external attributes and filesystem monitors; synthetic repository creation also uses an empty template and disables signing. The SOC playback removes default temporary artifacts on success or failure and returns its assessment inline; explicit output directories retain artifacts for inspection. Threat-intelligence playback success requires the exact expected provider request counts, including retry exhaustion. Focused regressions exercise each boundary.
- Proposed mitigation and validation: Rebuild and test release artifacts independently, review the exact release revision, inspect upstream provenance and license terms, and keep synthetic playback results separate from authorized live-integration evidence.
- Residual risk / status: The isolated playback uses the framework and test runtime copied from the same checkout, not an installed release artifact. Synthetic inputs make no live-service claim, and a same-authority actor can alter implementation, fixtures and expectations together. Vendor digests establish consistency, not upstream authenticity, freshness, vulnerability status or legal license approval. Installed-release validation and native provider evidence remain pending where those claims are required.

### T29: Gateway dispatch replay, identity substitution, or credential scope escape

- Attack path / prerequisite: A worker or gateway accepts a forged, expired, reused, or mismatched dispatch grant; a redirected POST reaches a direct provider destination; a gateway uses credentials outside the approved account, project, region, or model; ambient credentials leak across scopes; or an uncertain request is automatically retried and charged twice.
- Inherent impact: High; likelihood: Medium before deployment controls are verified; priority: P1.
- Existing evidence / limitation: The `v2` emulator broker binds a bounded `POST` body to a signed plan-scoped grant, exact gateway URL, and TLS SPIFFE URI, rechecks authorization immediately before sending, and consumes both dispatch and authorization IDs in a durable replay store. The `v3` `GatewayProductionDispatcher` additionally binds `execution_class: production`, opaque auth-profile and credential-reference identifiers, registered adapter version, endpoint-policy and worker-evidence digests, and positive request ceilings, using the gateway's own clock to prevent grant-revival via injected time. It consumes the one-use grant before resolving scoped credentials explicitly (no ambient or default credential lookup) and delegates only to a registered adapter that enforces exact canonical HTTPS provider target matching, direct TLS without redirects/proxies/retries, and strict text-only response normalization. Synthetic and controlled-transport tests cover replay, scope/identity/adapter/ceiling mismatch, direct egress, oversized bodies, malformed or tool-bearing responses, uncertain outcomes, credential scope mismatch, and redacted failure handling. The repository does not provision the production gateway, deployed mTLS/SPIFFE transport, provider credentials, worker route, or provider-side billing and deletion evidence.
- Proposed mitigation and validation: Verify production worker isolation, SSH host key, deployed mTLS/SPIFFE gateway identity, signer custody, replay-store durability, gateway-owned credential resolver custody, endpoint-policy freshness, provider retention/residency, and log redaction on the intended host. Exercise cancellation, timeout, duplicate delivery, and reconciliation with a separate engagement authorization and exact-revision human security review before a real canary.
- Residual risk / status: A compromised gateway or same-authority replay store can bypass local checks; `v3` policy and worker digests bind identifiers without verifying freshness or enforcing a deployment enablement switch. An authorization consumed before a disconnect may have produced an effect or charge; local cleanup cannot establish provider cancellation, billing, or deletion. Live provider qualification remains blocked without authorized production endpoints and accounts.

### T30: Exposure report disclosure or misleading intake result

- Attack path / prerequisite: Missing source collections silently become empty, malformed data is interpreted as a complete assessment, an installed skill streams real identifiers to the conversation, or a report write follows/replaces a pre-existing path.
- Inherent impact: High for private inventory disclosure or misleading prioritization; likelihood: Medium; priority: P1 before real-data use.
- Existing evidence / limitation: The CLI checks the supported version, bundle ID, and required fields in records that are present; absent evidence collections can pass intake. If advisories or components are absent, the queue can be empty. It reports malformed JSON and version errors without source values or paths, requires an explicit report destination or stdout opt-in, and creates a new file with exclusive creation and POSIX mode `0600`. Focused tests cover private output and existing-file/symlink refusal. The published JSON Schema is not enforced at runtime; some malformed fields can pass intake or raise errors.
- Proposed mitigation and validation: Limit direct workbench intake to the [documented local v1 input contract](../plugins/vulnerability-management/exposure-triage-workbench/README.md#supported-inputs). Review the source, shape, scope, and coverage before use. The Phase 1 native demo evaluates its bundled synthetic fixture. Verify the effective Windows directory and inherited file ACLs before handling sensitive data. Independently compare priorities with a sanitized expected queue. Support for untrusted bundles requires a separate change and validation.
- Residual risk / status: POSIX file mode does not protect against same-user or host-admin access, backup copies, or a shared parent directory. Windows privacy depends on the parent ACL. The synthetic CLI tests do not establish installed-host behavior, complete inventory, exploitability, or real-data retention.

### T31: Engagement report overclaim or disclosure from untrusted records

- Attack path / prerequisite: A caller supplies contradictory scope, provenance, scenario, or evidence links; reuses one run across incompatible coverage rows; or embeds private values in free text that reaches the report.
- Inherent impact: High for misleading assessment or private-data disclosure; likelihood: Medium; priority: P1 before real-data use.
- Existing evidence / limitation: Offline contract and semantic checks reject conflicting joins, excluded or duplicate targets, unsupported evidence strength, and scanner-only promotion. Output files are created exclusively with requested mode `0600` on POSIX, and Markdown is escaped. Windows privacy depends on the [operator-managed directory ACL](SECURITY_MODEL.md#private-directories-on-windows). Synthetic tests exercise these controls; neither a record hash nor schema validation authenticates the source or proves execution.
- Proposed mitigation and validation: Keep source bundles and reports in private storage with a retention policy; review and redact both output forms before sharing. Independently verify source identity, authorization, native execution, and the completeness of scenario coverage before relying on operational conclusions.
- Residual risk / status: Same-account readers, backups, and caller-authored text can expose private data. A consistent fabricated bundle can pass local checks. No native collector or live assessment evidence is established by this reporter.

### T32: Reproduction provenance spoofing, filesystem substitution, or authorization overclaim

- Attack path / prerequisite: A plan author supplies fabricated advisory or acquisition receipts, mislabels exact affected/fixed versions, embeds a command or misleading source URI, supplies a control-character file reference, substitutes a symlink or concurrent artifact, or presents a successful metadata check as permission to run a proof. A same-user process can change files after hashing or read the private report.
- Inherent impact: High if a caller treats preflight as execution authority or operational vulnerability evidence; likelihood: Medium for untrusted plans; priority: P1 before any execution integration.
- Existing evidence / limitation: The offline preflight accepts a versioned, strict three-case contract; it rejects unknown fields, malformed acquisition values, malformed decoder inputs, version contradictions, control-character file references before filesystem operations, path traversal, symlinks, oversized inputs, and mismatched SHA-256. Artifact reads are descriptor-relative with no-follow flags and bounded streaming; a changed file during a read is refused when its size or timestamps differ. The CLI creates a new owner-only report file. These checks do not authenticate the publisher, receipts, target, isolation, or authorization. A same-size and same-timestamp mutation may evade change detection, and bytes may change after the digest check.
- Proposed mitigation and validation: Keep positive, negative, and remediated synthetic refusal scenarios. Independently verify advisory and acquisition provenance, disposable inventory, engagement authorization, isolated execution, observed effects, and cleanup. At a future executor boundary, bind the exact artifact bytes and lab identity to a fresh authorization and revalidate them immediately before use. Do not promote the report's `offline_contract_validated` status to execution approval.
- Residual risk / status: This increment validates local metadata only. Native reproduction and cleanup evidence are absent; host administrators and same-authority processes remain outside the preflight's trust boundary. Operational coverage remains open.

### T33: Retest evidence forgery, result expansion, or closure overclaim

- Attack path and abuse cases: A caller can supply fabricated assessment reports, observations, cleanup receipts, or owner assertions; use normalized aliases of one affected asset to duplicate conclusions; combine many findings and assets to expand a bounded document into excessive result work; or present a private comparison report as proof that remediation and cleanup occurred.
- Trust boundary and data flow: Baseline and retest reports, observations, cleanup receipts, and owner claims cross from the caller into the offline comparator. Its private report then crosses a human review boundary. Every input and output string remains untrusted across both boundaries.
- Inherent impact: High for unsupported closure, concealed unresolved effects, or private-data disclosure; likelihood: Medium for routinely supplied local input; priority: P1 before operational closure use.
- Controls and mitigation: Versioned nested contracts and a 4 MiB document bound constrain input. Semantic validation requires the same engagement, chronological reports, exact canonical finding and asset identities, unique normalized assets within each finding, evidence joins, receipt digest consistency, bounded receipt content, and at most 10,000 expanded finding and asset results. Exclusive owner-only output creation reduces accidental disclosure. Every report remains `blocked` and carries independent source, owner, cleanup, authority, and run-binding gates as applicable.
- Validation evidence: `tests/test_engagement_retest.py` covers normalized duplicates, the aggregate result limit, large valid reports, cleanup v2 quarantine projection, evidence conflicts, identity changes, receipt tampering, live-plan gates, derivation checks, and private writes. `tests/step_defs/test_engagement_retest_and_closure_steps.py` executes every scenario in `specs/features/engagement-retest-and-closure.feature`.
- Accountable owner: COPS maintainers own schemas, bounds, comparator logic, and regression coverage. The engagement owner and designated human reviewer own source, owner, cleanup, authorization, and closure verification. The operational owner assignment for a deployment remains pending acceptance.
- Unresolved assumptions: Local validation cannot authenticate report authorship, observation time, owner identity, actual cleanup, plan or run authority, or independently generated receipt digests. Owner-only POSIX modes do not establish equivalent protection on Windows, shared storage, backups, or against same-authority tampering.
- Residual risk / status: Medium. The workflow supports conservative review but cannot independently establish remediation, cleanup, authorization, or closure.

Executable laboratory retest evidence adds a narrower authenticated review path; it does not relax the offline comparator or its closure gates:

- Trust boundary and attack paths: The persisted execution bundle remains untrusted. The reviewer must obtain the trusted laboratory registration, exact plan and target, terminal case-journal digest, and prior authorization-consumption ledger snapshot independently of that bundle. Reusing an environment ID with a changed clean-baseline digest or canary token, substituting a staged bundle or terminal journal, replaying a consumed authorization, forging or reordering run, cleanup, observation, and terminal timestamps, or racing two reviewers against the same stale ledger snapshot could otherwise promote fabricated evidence. A valid historical signature establishes record integrity, not current laboratory cleanliness, signer custody, or remediation.
- Controls and evidence binding: Verification requires a caller-supplied `TrustedLaboratoryContext` with provenance, a verified disposable container or VM registration, and exact environment, plan, target, clean-baseline, and canary bindings. It authenticates the execution authorization, complete supervisor endpoint identity and attestation, approval-consumption receipt, worker cleanup receipt, post-cleanup observation signature, finding and asset identities, content-addressed durable documents, staged recovery bundle, and exact independently anchored terminal journal digest. Historical receipt verification intentionally omits the live two-minute freshness window, but authenticated chronology requires the signed clean-baseline observation to precede the run, the run to precede cleanup, cleanup to precede the case observation, and the case observation not to postdate terminal journaling. Classification stages the exact review bundle in the atomic terminal record before publication, so a failed artifact write can be retried after restart without redispatch or authorization reuse. Verified outcomes remain candidate inputs with `closure_status=blocked` and `independent_review_required=true`; they cannot close a finding automatically.
- Abuse-case validation: Focused regressions reject altered trusted-registration baseline and canary values even when the environment ID, bundle, and journal anchor are unchanged, and reject clean-baseline observations at or after the authorized run start; delayed review remains valid only when historical signatures and all authenticated chronology and bindings remain intact. Other cases reject post-terminal observations, altered endpoint identity, plans, targets, receipts, bundle fields, durable documents, finding or asset joins, terminal records, prior-consumption snapshots, and incomplete cleanup. Publication-failure restart coverage verifies recovery from the staged terminal record and content-addressed idempotence without a second execution.
- Residual risk and required external transaction: The trusted registration, journal digest, signer trust stores, endpoint inventory, and prior-consumption ledger are externally administered trust anchors and can be replaced together by a same-authority actor. The supplied prior-consumption snapshot is read-only and non-atomic; concurrent reviewers or multiple stores require an external durable transaction that reserves or consumes the authorization before accepting evidence. Key governance, host isolation, native target state, independently operated cleanup observation, and deployment-specific retention remain outside local verification. These limits require human review and keep every outcome non-closing.

### T34: Service-validation audit substitution or unsafe retry

- Attack path / prerequisite: A provider fabricates evidence, or an actor replays or substitutes an approval receipt, prerequisite receipt, audit reference, dispatch correlation, or timestamp. An ambiguous post-dispatch outcome is retried automatically, or fixture transport closure is treated as proof that the target effect was reversed.
- Inherent impact: High; likelihood: Medium in an external worker integration; priority: P1 before expanding beyond the disposable loopback laboratory.
- Existing evidence / limitation: The durable ledger accepts approvals only for the exact engagement, named authority, and bounded issue and expiry window, rechecks expiry under its dispatch write lock, consumes each receipt once at dispatch, and consumes the exact prerequisite for controlled proof. Receipt uniqueness is limited to one SQLite database; the injected authorization authority must reject reuse across every ledger for the engagement, while the laboratory authority keeps that state only within its fixture process. The ledger stores the canonical plan digest, endpoint, action, attempt, approval metadata, and random dispatch correlation atomically with the dispatched state so uncertain work remains attributable after reopen. The loopback fixture rejects unaudited requests before returning evidence. Fixture-owned passive audit records bind action identities, evidence digest, random correlation, one-use reference, and dispatch and verification times. Provider-authored evidence claims are ignored. Ambiguity after durable dispatch remains uncertain and is not automatically retried. Current execution is limited to synthetic loopback fixtures.
- Proposed mitigation and validation: Retain ledger-reopen replay tests; exact prerequisite, correlation, reference, digest, endpoint, action, and time mismatch tests; and provider, verifier, and settlement failure tests. External deployment requires evidence from an independently administered observer, isolated worker, representative target, and explicit reconciliation and cleanup procedures.
- Residual risk / status: The fixture, verifier, and parser share one process and administrative authority and could be forged together. Connection closure does not prove rollback, effect reversal, external process cleanup, or target-side reconciliation. The laboratory provides no native or production target evidence.

### T35: Ordinary-language goal confused with authority or assessment

- Attack path / prerequisite: A goal contains several targets, a quoted or illustrative example, an excluded target, an unknown endpoint, or extra instructions, and the resolver guesses scope or silently drops intent. A target name matching request boilerplate or a Unicode lookalike may also cause a false or ambiguous selection. A caller may mistake a selected target for authorization or completed assessment.
- Inherent impact: High if a future executor trusts the selection without separate authorization; likelihood: Medium; priority: P1 before execution integration.
- Existing evidence / limitation: The offline resolver requires a supported positive assessment instruction, including a direct polite question, and one exact included target or a matching recorded `metadata.goal_selection.target`. It binds targets only from the parsed request subject, not the verb, polite framing, or supported detail. ASCII case variations count as the same target without equating Unicode lookalikes. It rejects recognized quotation and example forms, conflicting and multiple targets, excluded targets, overlapping network exclusions, selected domains at or beneath excluded domains, and details it cannot interpret. Duplicate ASCII case-insensitive target entries count as one selection without changing the contract digest. A raw scope-count cap runs before potentially expensive intake validation. It does not infer a target from unique scope membership. It retains unbound requested intent and a canonical contract digest, explicitly labels review unverified, and returns `needs_execution_path` and `not_assessed` without an ActionPlan. When contract validation succeeds, clarification responses also carry the Engagement ID and digest; invalid contracts do not. Engagement metadata is validated but not independently signed, and language recognition is deliberately narrow. The result contains an internal target identifier and must remain within the private review boundary.
- Proposed mitigation and validation: Keep positive and negative tests for exact, conflicting, multiple, excluded, quoted, and illustrative targets. Before adding headless execution, verify an actual worker adapter and operation, authenticated selection provenance, immutable plan persistence, idempotent lifecycle state, failure recovery, and exact authorization binding. Require exact-revision human security review.
- Residual risk / status: Unrecognized phrasing requires clarification, and an Engagement author can change metadata within the same trust boundary. This increment performs no semantic interpretation, executable planning, approval, worker dispatch, action, or resume. No live-target evidence is present.

### T36: Synthetic detection evidence confused with native SOC validation

- Attack path / prerequisite: A caller supplies fabricated or cross-tenant evidence, treats an out-of-window alert as a measured detection, or presents a deterministic fixture result as proof that a native SIEM or EDR detected an authorized action.
- Inherent impact: High for unsupported detection claims; likelihood: Medium when offline reports are shared without their evidence boundary; priority: P1 before operational use.
- Existing evidence / limitation: `cops/reporting/detection.py` validates tenant, action, rule, mapping, and time-window joins. The persisted four-outcome fixture and its public-command regression exercise detected, missed, ambiguous, and unavailable classification, including an out-of-window alert. The cross-tenant negative fixture remains rejected. Imported hashes establish internal integrity only, and fixture playback does not authenticate a source or execution.
- Proposed mitigation and validation: Keep the deterministic corpus and negative fixture executable through the public command. Preserve source, authorization, provider-completeness, and native-execution limitations in both report forms and practitioner documentation. Require separately authorized native action and independently verified telemetry and search evidence before making a SOC effectiveness claim.
- Residual risk / status: This increment validates offline import, classification, and report generation only. It provides no source authenticity, execution authorization, provider-wide search completeness, native SOC effectiveness, or cleanup evidence.

The Detection Quality pilot binds rule, fixture, evaluator, skill and schema revisions to the run. It accepts a complete positive request for the two packaged suites and revalidates persisted results before reporting success. A process with write access to the local checkpoint and program can replace both an artifact and its digest. The Copilot stdio tool accepts an original request or an opaque run ID. It resolves IDs inside a checkout-specific directory under the local user's state root and rejects malformed IDs and symlinked run directories or checkpoint files. It accepts no caller-supplied fixture path, command or destination. Other processes running as the same user share this trust boundary. The chat receives the run ID and synthetic case results, so its history can retain both. The resulting evidence concerns synthetic fixtures only. See the [pilot](detection-quality-pilot.md).

### T37: Routing disclosure, misleading assessments, or workflow scope expansion

- Attack path / prerequisite: An untrusted request or workspace file injects instructions into routing, discloses credentials to an optional classifier, selects an unregistered capability, or presents a preview as permission to execute. A workflow substitutes an output, replays an approval, expands its targets, or retries a write after an uncertain outcome.
- Inherent impact: High for unauthorized execution or disclosure; likelihood: Medium; priority: P1 before operational use.
- Existing evidence / limitation: Routing uses registered candidates and bounded, redacted features; ambiguity and classifier failure return clarification. Context discovery excludes sensitive filenames and raw state. Preview tests forbid connector, worker, approval and execution-state effects. Workflow definitions reject invalid types and cycles, compile executable stages into ActionPlans, bind outputs to persisted digests, and require fresh authorization for changed actions or targets. These controls rely on trusted local code, storage and registered handlers; they do not create an operating-system sandbox.
- Integrated laboratory evidence: The approval adapter independently reconstructs each next-stage plan from its typed configuration and previous observations, including exact service URLs and worker identity, before signing and atomically consuming a one-use authorization. Tampered prior inputs, destinations, actions, workers, authorization IDs, and replay are rejected. This local adapter does not provide an independent human approver or the production distinct-user authority boundary.
- Optional workflow signing boundary: Workflow discovery, validation, and
  unsigned fixture playback do not load cryptographic dependencies. Only an
  explicitly requested caller-owned Ed25519 signing path loads the optional
  `crypto` extra. If unavailable, it fails before producing evidence that claims
  a signature or authenticity. A locally verified signature still establishes
  integrity only; key anchoring remains external evidence.

- API replay boundary: Effective role-session credentials, complete budgets and destination allowlists are approval-bound. Execution uses owned snapshots so caller mutation during approval consumption cannot alter wire behavior. Tests reject altered requests before DNS or approval consumption, validate each redirect, pin numeric connections to checked DNS results, verify the TLS chain and original hostname, require an explicit TLS 1.2-or-newer minimum, reject unsafe supplied contexts, and prevent late dispatch after deadline expiry. Supplied TLS contexts are rechecked before use so later weakening cannot dispatch a request; stricter contexts are preserved without mutation. Cross-origin redirects cannot retain a body or credential-bearing header. Transport failure stops the batch; an observed `403` or `429` remains assessment evidence. Local signed, persisted approval tests do not prove separately administered worker isolation.
- API assessment redaction boundary: A Boolean GraphQL object-access observation
  is derived from bounded response semantics before opaque body redaction. Only
  that non-secret observation, not the payload, object ID or error message, survives
  persistence. Raw bodies override conflicting supplied metadata; invalid metadata
  fails closed and legacy digest-only reports remain inconclusive. Saved metadata
  is caller-controlled assessment evidence, not authenticity or execution authority.
  Regressions cover corrected access, disclosure alongside errors, malformed error
  codes and repeated redaction. The repository acceptance gate requires all named
  local-service cases without skips; the offline package gate cannot stand in for
  them. The disposable GraphQL fixture recognizes only its exact object-query
  shape with a linear-time parser after bounded transport parsing; unsupported
  documents fail closed. Loopback listeners still do not qualify isolation or
  production providers.
- WebSocket boundary: An approved version 1 operation binds explicit text messages,
  exact isolated sessions, allowlist and frame/byte/deadline budgets. The existing
  mediator owns resolution, numeric connection and original-host verified TLS;
  the framing module cannot connect, resolve, redirect or create approval. Client
  frames use fresh random masks; the upgrade validates the server accept value.
  Both directions and control frames consume finite budgets; announced lengths
  are rejected before payload allocation/read. Binary/fragmented/compressed data,
  extensions, subprotocols, malformed upgrades and invalid closes fail closed.
  Canonical handshake fields, reply digests, completed-I/O counters and validated
  close codes are retained, not raw messages, close reasons or arbitrary headers.
  Cancellation attaches the TLS socket before its handshake and interrupts I/O
  with kernel socket shutdown. SSL state and final descriptor closure stay with
  the worker: cross-thread SSL shutdown/close raced with an in-flight handshake
  in CPython 3.15 coverage testing and could retain a worker until its timeout.
  HTTPS/WSS timeout and cancellation regressions check ownership, peer closure
  and worker exit; late DNS cannot dispatch. Failed batches stop and release local receipt
  provenance without making consumed approval reusable. Vulnerable/corrected
  role fixtures, real TLS, malformed peers, control floods, boundary budgets,
  timeout/cancellation and fresh-approval recovery are regression targets.
  Unread peer traffic can still reach kernel buffers; counters do not establish
  independent wire metering, source authenticity, rollback, isolation or provider
  qualification. Exact-revision independent security review remains required.
- Git-history boundary: A registered Git adapter reads bounded ordinary repositories with hooks, lazy fetch, replacement objects and interactive prompts disabled. It refuses linked metadata, alternates and unsafe paths. A configured SHA-256 pin is verified while copying the executable into private temporary storage before invocation. The scanner emits fingerprints and content-free counts for bounded COPS, GitHub PAT, AWS identifier, Bearer and PEM private-key shapes; the laboratory verifies a synthetic credential removed from HEAD remains discoverable in history without changing source bytes. Matches do not establish validity. Unsupported formats and encoded values remain outside coverage; new pattern corrections verify redaction and source immutability.
- Runtime prerequisite: The disposable container's root-owned prerequisite manifest binds its Git executable. Its bounded temporary filesystem permits execution of the private pinned copy; dropped capabilities, no-new-privileges, a read-only root and independently checked network isolation remain required. Temporary executable storage alone is not an isolation boundary. The container is destroyed after checking service shutdown and restoration.
- Proposed mitigation and validation: Keep held-out routing, redaction, timeout, malformed definition, output tampering, replay, retry, cancellation and duplicate-write tests. Review exact destinations and concrete plans before approval. Provision isolation independently, exercise actual service effects and verify restoration before laboratory readiness. Require separate provider evidence before live-support claims.
- Residual risk / status: Same-user storage substitution, misleading operator-supplied evidence, novel credential formats, unknown classifier-provider retention and unverified acquisition tools remain boundaries. Offline findings and report exports cannot authenticate supplied evidence. The service harness requires a verified isolation boundary; unsupported hosts remain blocked rather than accepted through marker files. Independent human review of the expansion is pending.

### T38: Parser execution, report promotion, or laboratory evidence overclaim

- Attack path / prerequisite: A submitted binary, encoded script, configuration, log or report causes unbounded parsing, executes content, leaks a credential, or promotes incomplete evidence into a verified finding. Fabricated telemetry, a marker file, or an uncontained localhost exercise is presented as proof of isolated activity and cleanup.
- Inherent impact: High; likelihood: Medium; priority: P1 before real-data use or readiness promotion.
- Existing evidence / limitation: Assessors bound bytes, records and decoding and never execute submitted content. Normalized scanner collections reject more than 1,000 records before analysis, preventing a truncated prefix from becoming a clean result. Repeated findings receive deterministic, occurrence-distinct identifiers without using raw source or scanner text, so report code mappings retain every finding. Heavy acquisition and unsupported native formats require registered adapters. The EVTX adapter pins its parser and dependency, verifies SHA-256 and structural CRCs, and parses private snapshots under Linux resource limits and a deadline. It rejects malformed XML and mismatched record identities, emits only allowlisted derived fields, and counts unsupported records as partial evidence. Binary fixtures establish synthetic import behavior; they do not establish native Windows acquisition. The child process alone is not a network or same-user isolation boundary. Reports preserve verification and provenance, validate file/line references and separate inconclusive JUnit outcomes. Purple-team evaluation requires every expected predicate on correlated telemetry and alerts; a different alert with the same correlation ID and time window cannot verify a detection. Equal or conflicting duplicate expected field paths fail with `duplicate_expected_telemetry_field` before a handoff, rule proposal, or detection result can discard one predicate. The evaluator executes a limited, explicit Sigma/KQL subset against attack and benign fixtures. Four labelled views of captured service evidence exercise detection, instrumentation-gap, detection-gap and indeterminate outcomes with source and handoff digests. Laboratory receipts distinguish actual requests, telemetry and restoration from independent isolation evidence.
- Proposed mitigation and validation: Test vulnerable, corrected, benign and insufficient inputs; verify forensic hashes without altering originals; exercise exactly 1,000 and 1,001 scanner records and repeated scanner and syntax-tree findings; require offline SARIF conformance to the bundled, hash-pinned official schema with local references and disabled retrieval; reject malformed exports and test report redaction and status preservation. Keep correction tests for equal and conflicting duplicate telemetry fields and valid multi-field predicates. Reject unsupported rules and formats explicitly. Run the separate laboratory gate on an authorized isolated host and retain native-platform worker and filesystem CI.
- Residual risk / status: Pattern-based source review, configuration projections and pinned advisory fixtures have limited coverage. Metadata cannot prove source authenticity, runtime reachability, cloud behavior, malware safety or provider resistance. Laboratory and live readiness remain incomplete when required checks are unavailable. No automated gate closes the independent human-review backlog.

Laboratory HTTP requests also reject non-loopback destinations before I/O,
disable environment proxies and redirects, and bound responses and socket waits.
`tests/test_laboratory_http_client.py` exercises these controls against an actual
disposable service, including an unvisited redirect target and oversized evidence.

Actions checkout evidence is scoped to one sequence item and its direct `with`
mapping. This prevents an attacker from hiding head checkout by reordering step
keys or causing a false finding through neighboring actions or environment text.
Duplicate input mappings and unsupported YAML forms remain coverage gaps. The
parser does not evaluate actions or claim general YAML interpretation.

Cloud IAM observations do not infer effective access from a conditional Allow
statement. Any `Condition` field leaves that statement unresolved; syntactically
public principals and wildcard actions alone cannot override this gap. Separate
unconditional statements remain assessable. Full condition and policy precedence
evaluation requires a separately validated adapter and request context.

### T39: Stateless tool authority, provenance, or supplied-evidence overclaim

- Attack path / prerequisite: A caller supplies misleading evidence or task
  text and treats the transformed result as an authenticated observation,
  executed action, live assessment, or authority grant. A consumer treats a
  catalog skill-reference label as a runtime path and reads an unintended file,
  or malformed and deeply nested JSON exhausts local resources.
- Inherent impact: High; likelihood: Medium; priority: P1 before release or
  real-data use.
- Existing evidence / limitation: A fixed registry exposes only 19 operations
  through shared CLI/MCP dispatch. Closed schemas, byte, depth, node, item, and
  output limits, duplicate-key and non-finite-number rejection, and sanitized
  errors constrain inputs. Declarations deny network, durable writes, sample
  execution, and execution authority. SOC handoff does not run its query; work
  escalation returns a blocked proposal. Skill references are returned only as
  provenance labels and are not resolved or opened. These controls do not
  authenticate evidence, isolate the same user, or prevent a caller from
  misusing a valid result outside COPS.
- Proposed mitigation and validation: Retain exact CLI/MCP catalog and result
  parity tests, negative schema and resource-bound cases, input-immutability
  checks, process-termination/no-state checks, and installed-wheel exercises.
  Review the exact integrated revision independently before release. Qualify
  live providers and transports separately, and keep documentation explicit
  when source-provenance paths are not present in an installed artifact.
- Residual risk / status: The host, installed code, local operating-system
  identity, and output handling remain trusted. Supplied data can be sensitive,
  adversarial, stale, or false. Direct PR1 calls have no durable recovery or
  remote isolation, and they establish neither live service behavior nor
  independent authorship. PR2 adds an explicit durable wrapper without changing
  those direct-call semantics. The generated inventory and standalone bundle
  add inert discovery and portable offline packaging without changing those
  authority boundaries. Final PR3 scenario evidence and independent human
  security review remain pending.

### T40: Durable run storage, claim race, or delegation-evidence overclaim

- Attack path / prerequisite: A caller substitutes runtime configuration or
  stored payload bytes, exploits competing resume/cancel/recover processes,
  exhausts one production reservation index or uses the split indexes to exceed
  the intended checkout-wide capacity, replays a delegation response, or presents
  an untrusted label or peer claim as authenticated execution evidence.
- Inherent impact: High; likelihood: Medium; priority: P1 before release or
  real-data use.
- Existing evidence / limitation: PR2 uses one private `RunStore` event model
  for request/result binding, claim, cancellation, and abandoned-claim recovery.
  Owner-only absolute configuration, no-symlink state, content digests, atomic
  store events, terminal-state fencing, and a 64-record bound within each
  `RunStore` index constrain
  tampering, races, and local exhaustion. A bounded snapshot of installed COPS
  Python sources and packaged or declared runtime assets rejects drift before
  handler execution. Recovery and terminal-slot reservation prevent an
  interrupted boundary claim from stranding a nonterminal run. A cancellation
  recorded during active evaluation also survives a worker crash: recovery
  produces a terminal cancelled record without rerunning the handler, and
  repeated recovery appends no event. Delegation acceptance binds the recorded
  digest and scope, treats peer content as `untrusted_peer_claims_only`, denies
  execution authority, permits exactly one successful acceptance, and rejects
  every identical, changed, or concurrent retry as `delegation_replayed`
  without changing the receipt. These controls do not authenticate peers,
  isolate a malicious same-user process, qualify a live provider, or authorize
  any external action.
- Proposed mitigation and validation: Retain all-19 durable wrapper coverage,
  cross-process resume/cancel/recover races, legacy-state rejection, unsafe
  configuration and symlink tests, capacity checks shared by offline run and
  delegation records, production-entrypoint coverage for the intended shared
  checkout-wide limit, strict one-use delegation substitution and replay cases, combined
  active-cancellation/worker-crash recovery, interrupted boundary-claim
  recovery, installed-runtime drift rejection before execution, and installed-
  wheel CLI/MCP restart acceptance. Independently review the exact integrated
  revision before release and qualify native/live behavior separately.
- Residual risk / status: A same-user process or compromised installation can
  still observe or interfere with local state within the host trust boundary.
  The current 64-record bound is per production index: offline/delegation,
  operations, and Triad can collectively exceed the intended checkout-wide
  limit, while any one index can reject new work under load. It does not provide
  scheduling fairness. The required correction derives one capacity scope
  from the canonical authenticated physical Git checkout root for all four
  public surfaces while leaving offline/delegation runtime evidence bound to
  `INSTALLATION_ROOT`. On POSIX, outside a Git worktree, an installed wheel may
  scope by physical current directory; root/subdirectory equivalence requires a
  Git marker or explicit root. Native Windows is unsupported for this
  shared-capacity path and fails closed because its private-state and Git-scope
  trust checks do not yet provide a DACL-backed equivalent to the POSIX
  owner/mode boundary. The correction PR, exact reviewed head, merge revision,
  combined-main revision, exact source selectors, package/bundle qualification,
  hosted/security checks, and review disposition are all **PENDING** before this
  capacity claim closes. The
  runtime snapshot excludes the interpreter, standard
  library, operating system, and undeclared resources, so it is not complete
  installed-environment attestation. Offline and installed-wheel evidence
  establishes no authenticated peer identity, live service behavior, native
  integration, or independent human review. The separate generated inventory
  and standalone bundle do not widen lifecycle authority; final scenario parity
  remains pending.

### T41: Generated inventory omission or standalone-bundle authenticity overclaim

- Attack path / prerequisite: A declaration is omitted or promoted despite an
  unresolved dynamic command; generated metadata drifts from the registry; an
  exported bundle contains a link, unsafe path, missing, altered, or extra file;
  or a consumer treats co-located hashes as proof of source authenticity.
- Inherent impact: High; likelihood: Medium; priority: P1 before distribution or
  release claims.
- Existing evidence / limitation: Generation closes the catalog at 28
  operations, 273 feature rows, 23 package manifests, and four operation schemas.
  It retains the one unresolved dynamic CLI declaration as unsupported and keeps
  `package_feature_complete: false`. The exporter requires a new absolute output
  destination and writes a closed sorted inventory. Its launcher verifies safe
  relative paths, regular non-link files, sizes, SHA-256 values, and absence of
  extras before importing COPS. It verifies exact modes on POSIX; Windows does
  not provide equivalent POSIX mode bits, so access depends on operator-managed
  ACLs. The manifest records
  `authenticity: false`. These controls cannot establish the provenance of the
  source graph, manifest, interpreter, operating system, or transfer channel and
  do not isolate a malicious same-user process. Source packaging checks tracked
  bytes against the Git index on Windows, but cannot verify executable-bit
  agreement with the index on that platform.
- Proposed mitigation and validation: Retain exact inventory-generation checks,
  the feature coverage and unresolved-declaration selectors, deterministic export
  and pre-import tamper cases, source and foreign-directory wheel exports, and
  CLI/MCP restart coverage for stateless, lifecycle, and delegation operations.
  Preserve an explicit cryptographic provenance or trusted-signing requirement
  if authenticity becomes a release claim. Independently review the exact
  integrated revision before release.
- Residual risk / status: The closed manifest provides consistency, not
  authenticity, and does not qualify live providers, native hosts, external
  execution, peer identity, or independent human review. Final PR3 acceptance is
  pending; issue #334 also remains open pending owner approval of the proposed
  retired-execution scope amendment or implementation of the original scope.

## SAFE MCP framework assessment (2026-12-14)

This source-based assessment covers the local stdio MCP entry points initially
assessed at COPS revision `0045a67b6450a6662d65f89a49462c36d1118e70`: the 28-operation
`tools mcp` catalog, the separate `operations mcp` and `triad mcp` lifecycle
transports, and the local agent/MCP fixtures where they inform a boundary. Issue
#399 implementation evidence was subsequently reconciled at immutable integration
revision `55556c1ccdbd8fc72848c83522623c6a3cb403e3`, comprising transport commit
`16e5a2a`, reservation commit `ca30660`, and retention commit `55556c1`.
Transport PR #400 merged to main at
`06a1c15c9a88dc568b9cf6a1e6409f868cd7498d`, and capacity PR #401 merged at
`5e7c84cdd9451ef357972442960d46b0394eb6f5`. Retention PR #402 merged at
`4436224985df349e83f5e6a4e43f8f15988b7725` from reviewed head
`16ce1f89805596fa8c14bfe79f1f0cb794e9003e`; documentation merge evidence is tracked in #399.
These revisions and gates do not establish live-host behavior. Interim retention review head
`e1b0afcc1fee7efd6ee240e59167143d9e96c08b`, saved-runtime-binding fix
`72b7fb05da407b5ff4b70188f247dd7ba9a31dd4` (delivery cherry-pick
`930b086`), and hot-run-journal fix
`6fbb367cc6ff8d87f5db5fdca39b77b5c17da79f` (delivery cherry-pick in reviewed
#402 head `16ce1f89805596fa8c14bfe79f1f0cb794e9003e`) provide the final merged source evidence:
it adds default discovery of existing offline, public-operations, and public-Triad
state roots, skips only a valid absent optional XDG parent, creates no state
directories for an empty preview, freezes one reservation snapshot against
concurrent inserts, adds saved-snapshot partitioning and apply, persisted-evidence surface
classification, persisted delegation-version checks, exact integer-nanosecond
cutoffs, evaluation-lock recovery from quarantine after a rename crash,
mutation-free rejection of legacy reservation schema v2 and a hot reservation
rollback journal during preview, a clean fresh-HOME preview, a complete 64-item
apply with `RLIMIT_NOFILE=256`, and bundled-schema validation of the public
`idempotency_expired` response. Authenticated saved admission inputs preserve
terminal Detection Quality and Security Logging classification after a runtime
snapshot upgrade and reject tampered bindings as `verification_failed`.
Nonrecovering retention preview and apply preflight preserve genuine hot run
database and rollback-journal bytes, existence, and directory entries, while an
ordinary `RunStore` read still performs recovery. The saved-binding handoff
reports eight focused cases passing plus Ruff and plan validation; the hot-
journal handoff reports 35 retention, 17 store, and seven BDD tests passing. At
exact reviewed #402 head `16ce1f89805596fa8c14bfe79f1f0cb794e9003e`, the
533.8-second local full-profile gate passed, including installed-wheel,
standalone-bundle, 80% coverage, Ruff, and pip-audit checks. Hosted suite
`49395668594` completed successfully across Headless conformance, Linux, macOS,
Windows, lab, SBOM, and validate; current-head CodeQL/security and Snyk checks
also passed. All 11 review threads were resolved before merge, with no
current-head Codex review response. Post-merge main workflows also passed at
`4436224`: repository checks `49396709302`, security/quality `49396709335`,
CodeQL `49396709349`, and docs site `49396709425`. These results establish
merged source, merged-main CI, and exact-head package/bundle evidence.
Documentation merge evidence is tracked in #399. Future live provider or bridge
qualification is separate deployment scope and does not block this local
source, stdio, and package assessment.
Independent human validation of the threat model remains separate from the
owner-authorized implementation-merge batch and does not block an already
authorized implementation merge. It is nevertheless a hard issue #399 closure
gate: the issue must remain open until the user records the independent reviewer,
date, accepted final integrated revision, and disposition of every finding. The
[SAFE MCP website](https://www.safemcp.org/) uses
older `SAFE-*` examples. The current [SAF-MCP registry](https://github.com/secure-agentic-framework/saf-mcp/blob/d3d40297c478d2680d315399b6aaf317e5aa15b8/research/framework-model.yml)
uses `SAF-*` identifiers and version 2. Its MCP Profile contains 76 active
techniques at the pinned upstream revision, retrieved 2026-12-14. No official
identifier crosswalk was found; a website `SAFE-*` ID is not assumed to mean
the same thing as a registry `SAF-*` ID. The groups below are COPS trust-boundary
categories, not SAF-MCP tactics. Each listed ID has the `SAF-T` prefix.

The pinned registry contains 86 unique `SAF-T` identifiers across all profiles;
the 76-row assessment is specifically the active MCP Profile subset. The live
homepage advertised “80+ Techniques” when checked on 2026-12-15, but that
framework-wide headline does not establish a newer MCP Profile count or replace
the immutable registry snapshot. A future upstream taxonomy change requires a
new registry diff and assessment update rather than an inferred row expansion.

The pinned registry classifies technique documentation as 28 `stable`, 35
`under_review`, and 13 `draft`, and its evidence as 43 `demonstrated`, 24
`research-derived`, and 9 `observed`. Those are upstream maturity labels, not
COPS validation results. In particular, a `stable` or `demonstrated` technique
does not establish that COPS is safe, and a `draft` or `under_review` technique
is retained in the assessment rather than treated as settled taxonomy. The
[76-item traceability appendix](security/SAF_MCP_TRACEABILITY.md) records every
current `SAF-T` identifier, name, upstream maturity, COPS boundary disposition,
evidence pointer, owner, and residual closure condition.

The initial documentation assessment was introduced by COPS commit
`e54a6a9b6e9290f989f7b9a1fbdfdae69b949bba` against source baseline
`0045a67b6450a6662d65f89a49462c36d1118e70`. The exact revision containing this
follow-up must be recorded in delivery evidence; a documentation commit cannot
self-identify its final Git object ID. Framework evidence is pinned separately
to SAF-MCP commit `d3d40297c478d2680d315399b6aaf317e5aa15b8`, registry version 2.

| COPS boundary | MCP Profile technique numbers (`SAF-T` prefix) | Source-based disposition |
| --- | --- | --- |
| Supply, installation, server identity | 1002, 1003, 1004, 1006, 1203, 1207, 1405, 1406 | Installed COPS code, host, OS identity, and same-user processes remain trusted. Runtime snapshots and bundle hashes detect bounded changes but do not authenticate origin or the complete environment; see T40-T41. |
| Discovery metadata and content entering host/model planning | 1001, 1008, 1102, 1110, 1401, 1402, 1501 | `tools/list` is inert and generated from a fixed registry. Descriptions, labels, supplied evidence, and successful result text are still data that a host/model could misinterpret as instructions; see T39 and T25. |
| Network, browser, OAuth, and transport identity | 1005, 1007, 1009, 1202, 1304, 1308, 1407, 1408, 1507, 1706, 1707 | The supported servers use a host-launched local stdio pipe, with no listener, OAuth flow, browser flow, or authenticated remote peer. A host bridge or future remote adapter needs its own identity, endpoint, and authorization assessment. |
| Caller request becoming delegated tool authority | 1103, 1106, 1112, 1302, 1307, 1403 | Closed schemas and fixed dispatch constrain requests. Work proposals and delegation receipts deny execution authority; peer claims are untrusted and replay is rejected. The stdio peer and its authority remain host-controlled; see T39-T40 and T27. |
| Untrusted input reaching process, files, or secrets | 1101, 1105, 1206, 1303, 1305, 1502, 1503, 1505, 1506, 1606 | Direct tools have no command, credential, output-destination, or caller-selected host-path fields. Bounded parsing and private state constrain misuse, but malicious installed code and same-user interference are outside this process boundary. |
| Responses, peer content, and context entering a consumer | 1404, 1504, 1603, 1701, 1703, 1704, 1705, 1902 | Results are bounded and protocol errors sanitized. Successful results can repeat sensitive or adversarial supplied content; evidence hashes and peer labels do not authenticate truth or confer authority; see T39-T40. |
| Enumeration and collection | 1601, 1602, 1604, 1605, 1801, 1802, 1803, 1804, 1805 | The supported headless operations transform caller-supplied data and expose a finite catalog; they do not discover live hosts, services, credentials, or external resources. Inventory output itself reveals declared local capabilities to the controlling peer. |
| Outbound action, exfiltration, and impact | 1901, 1903, 1904, 1910, 1911, 1913, 1914, 2101, 2102, 2103, 2104, 2105 | The 19 direct operations do not contact external services, execute samples, or write durable state. Lifecycle operations do write local private state; stdout and host logging can carry sensitive supplied data. A compromised installation is not network-isolated by stdio. |
| Persistent metadata, memory, and model corpus | 1201, 1204, 2106, 2107, 3001 | Lifecycle records persist requests, results, and delegation evidence in bounded local storage. They are not agent memory or a model corpus. Storage access and retention remain operator responsibilities; see T40. |

The highest-priority *integration* risks are tool/result prompt injection and
false-evidence promotion, unauthorized authority through a host bridge, and
installation or tool-catalog substitution. The fixed catalog, closed requests,
untrusted-peer labels, and no-execution declarations reduce these paths inside
COPS; they cannot make an external model ignore hostile text, authenticate the
installed package, or authorize a remote caller. Before any remote bridge,
live-provider connection, or real private-data use, the host owner must verify
the exact installed source and catalog, isolate the server identity, enforce
caller/action authorization, protect output and state, and review the new data
flow. The deployment-specific named human owner and evidence remain unassigned.

The current local implementation also has these bounded availability and
retention exposures. They are source-observed risk hypotheses under a peer that
controls the launched pipe or same-user state, not claims of remote exploitability:

| Risk | Current evidence and control | Residual action and validation |
| --- | --- | --- |
| Split production reservation indexes and lifecycle reservation exhaustion (P2 locally; reassess before sharing the pipe) | PR #401 proves that `RunStore.create_run_idempotent` atomically stops at 64 request rows and checks exact-key replay before capacity rejection within one index. `tests/test_orchestration_store.py::test_all_idempotent_callers_share_atomic_reservation_capacity` and `tests/step_defs/test_orchestration_run_store_steps.py::test_idempotent_callers_share_one_atomic_reservation_limit` use one `RunStore` with namespace-like ID prefixes. The PR #401 production baseline resolved offline/delegation, operations, and Triad callers to separate reservation indexes, so those selectors do not prove one checkout-wide production boundary. | A caller can consume the remaining slots in any index, and split roots permit aggregate reservations above the intended checkout-wide limit. Restrict pipe access, monitor and protect every state root, and retain exact-key replay behavior until correction delivery. The required correction derives both one capacity scope and the production `RunStore.checkout_dir` local namespace from the canonical authenticated physical Git checkout root across all four surfaces; `INSTALLATION_ROOT` remains only the offline/delegation runtime-evidence input. On POSIX, a non-Git installed wheel may use physical cwd; root/subdirectory equivalence requires a Git marker or explicit trusted root. Native Windows is unsupported for this shared-capacity path and fails closed because its private-state and Git-scope trust checks do not yet provide a DACL-backed equivalent to the POSIX owner/mode boundary. Migration requires a private explicit inventory, including an explicit empty inventory, and digest-bound exact apply with inventory-completeness and operator-quiescence attestations. Crash-pending admission intents remain visible until bounded digest-bound `reconcile-capacity` binds absolute scope, cutoff, and quiescence attestation; they never expire automatically. Aggregate migration refuses before mutation above 64 active reservations or 1,024 tombstones. Public retention preflights a ready, complete pool before opening local migration or recovery, reserves whole-batch tombstone headroom, persists a crash-recoverable retiring intent, writes each local tombstone before releasing its matching same-scope slot, and may leave authenticated per-entry progress after a crash. No successful response may report a partial batch; exact same-digest `retire` retry resumes progress without double release, and admission reconciliation cannot discard retirement progress. Missing, inconsistent, or inventory-incomplete state, including a known omitted legacy store, refuses without mutation. Direct APIs independently bound items, bytes, paths, and work. Quiescence is operator attestation rather than a same-user writer fence; violating same-user writers are not fenced. These are required source semantics, not delivered evidence: correction PR, exact reviewed head, merge and combined-main revisions, exact regressions, local/package/bundle gates, hosted/security checks, and review disposition are **PENDING**. |
| Unfinished oversized frame stalls the single stdio reader (P2) | Integration commit `16e5a2a` terminates oversized unterminated frames after a bounded prefix on all three MCP surfaces. `tests/test_mcp_transport.py::test_oversized_unterminated_frame_stops_without_waiting_for_eof`, `::test_final_encoded_jsonrpc_reply_is_limited`, and `tests/step_defs/test_mcp_stdio_transport_steps.py::test_oversized_unterminated_frame_ends_each_stdio_session` cover termination and encoded reply bounds. | The local parser no longer waits for EOF on that frame, but a host still needs process deadlines and bounded output consumption. Qualify the exact merged/package revisions and live host separately. |
| Large repeated replies and sensitive result retention (P2 locally; P1 for real private data) | Tool results are returned as both `structuredContent` and text, within explicit reply limits; `tests/test_headless_tools_mcp.py` exercises a reply above 17 MiB. Lifecycle requests and results are stored in private files with ownership, link, and symlink checks. | Repeated maximum-size calls can pressure the pipe and host buffers. Successful results and retained records may contain supplied private data. Bound host consumption, restrict logs/backups, set retention and deletion rules, and test repeated large calls. |

Issue [#399](https://github.com/sodejm/cops/issues/399) tracks closure of these
implementation and evidence gaps. The transport and retention controls are
implemented and have named source regressions. PR #401 provides merged evidence
for atomic capacity and replay ordering within one reservation index, but its
single-store selectors do not establish the intended production topology. The
required source correction and production-entrypoint evidence remain a delivery
dependency. Its PR, exact reviewed head, merge and combined-main revisions,
exact selectors, local/package/bundle qualification, hosted/security checks,
and review disposition are **PENDING**;
PR #402 merged at `4436224985df349e83f5e6a4e43f8f15988b7725`, and documentation merge evidence is tracked in #399. Exact-head installed-wheel and
standalone-bundle checks passed, as did hosted suite `49395668594` across
Headless conformance, Linux, macOS, Windows, lab, SBOM, and validate, plus
current-head CodeQL/security and Snyk. This document does not prove live hosted behavior; documentation merge
evidence and issue closure are recorded in #399.
Post-merge main workflows passed at `4436224`: repository checks `49396709302`,
security/quality `49396709335`, CodeQL `49396709349`, and docs site
`49396709425`.

| #399 acceptance gate | Required closure evidence | Status in this assessment |
| --- | --- | --- |
| Bounded stdio reads and final responses | All MCP surfaces terminate an oversized unfinished frame promptly while legitimate responses above 17 MiB remain supported. | Implemented at integration commit `16e5a2a` and merged by PR #400 at `06a1c15c9a88dc568b9cf6a1e6409f868cd7498d`; named unit and BDD selectors cover all surfaces. Exact reviewed-head installed-wheel, standalone-bundle, and hosted qualification passed; documentation merge evidence is tracked in #399. Future live-host validation is a separate deployment review and does not block this local source/stdio/package assessment. |
| One atomic reservation limit | One 64-reservation limit covers offline, delegation, Detection Quality, and Triad regardless of ID prefix; same-key retry remains idempotent and errors are sanitized. | **Required correction contract; delivery evidence pending.** PR #401 merged atomic 64-row capacity and replay-before-rejection within one `RunStore`, but its named selectors use one test store with namespace-like prefixes and do not prove the production topology. The correction must place a pool under the canonical operations state home, with quota and production `RunStore.checkout_dir` local namespaces scoped by the canonical authenticated physical Git checkout root across all four surfaces; offline/delegation retains `INSTALLATION_ROOT` only as a runtime-evidence input. Required regressions cover public-factory scope sharing and isolation, explicit empty-inventory initialization, private bounded inventory, phase-bound digest retry across legacy upgrade checkpoints, valid-content and same-path replacement rejection, aggregate oversubscription, visible pending-intent reconciliation, omitted-store refusal, direct-API bounds, whole-batch retirement headroom, retiring-intent recovery, and exact retry. On POSIX, a non-Git installed wheel may use physical cwd, and root/subdirectory equivalence requires a Git marker or explicit root. Native Windows is unsupported for this shared-capacity path and fails closed because its private-state and Git-scope trust checks do not yet provide a DACL-backed equivalent to the POSIX owner/mode boundary. Quiescence is not an enforced same-user writer fence. Correction PR, reviewed head, merge and combined-main revisions, exact selectors, local/package/bundle gates, hosted/security checks, and review disposition are **PENDING**. |
| Operator retirement and expiry | Operator-only `cops state retire --before <RFC3339>` previews by default; `--apply <PLAN_DIGEST>` binds application to the exact current plan and repeatable `--abandon-run <RUN_ID>` names only classifier-approved inactive records. This is an operator CLI, not an MCP method. Deletion is crash-safe and durable tombstones are capped at 1,024. Retirement refuses before mutation at the limit; retired keys continue to return `idempotency_expired` after restart, with no automatic eviction or key reuse. | Implemented at integration commit `55556c1` and merged by PR #402 at `4436224985df349e83f5e6a4e43f8f15988b7725` from reviewed head `16ce1f89805596fa8c14bfe79f1f0cb794e9003e`. Interim review head `e1b0afc` adds default discovery of all three existing state roots, skips only a valid absent optional XDG parent, creates no state directories for an empty preview, freezes one reservation snapshot against concurrent inserts, applies each reservation through its saved snapshot, classifies public surfaces from persisted evidence, checks persisted delegation versions, converts cutoffs with exact integer nanoseconds, and recovers the evaluation lock after a quarantine rename crash. It also proves mutation-free preview rejection for legacy reservation schema v2 and a hot reservation rollback journal, clean fresh-HOME preview, complete 64-item apply under `RLIMIT_NOFILE=256`, and bundled-schema acceptance of `idempotency_expired`. Saved-binding fix `72b7fb0` (delivery cherry-pick `930b086`) replays authenticated saved admission inputs for terminal Detection Quality and Security Logging records after a runtime snapshot upgrade and rejects tampered bindings as `verification_failed`; exact regressions are `test_terminal_operation_preview_uses_authenticated_saved_runtime_binding` and `test_terminal_operation_preview_rejects_tampered_saved_runtime_binding`. Hot-journal fix `6fbb367` (delivery cherry-pick `16ce1f8`) makes preview and apply preflight preserve genuine hot run database and rollback-journal bytes, existence, and directory entries while ordinary reads retain recovery; exact regressions are `test_retention_preview_preserves_hot_run_database_and_journal`, `test_retention_apply_preflight_preserves_hot_run_database_and_journal`, and `test_ordinary_read_still_recovers_hot_run`. At the exact reviewed head, the 533.8-second local full-profile gate passed, including installed-wheel, standalone-bundle, 80% coverage, Ruff, and pip-audit checks. Hosted suite `49395668594` completed successfully across Headless conformance, Linux, macOS, Windows, lab, SBOM, and validate; current-head CodeQL/security and Snyk also passed. All 11 review threads were resolved before merge, with no current-head Codex review response. The classifier treats Detection Quality `completed`/`cancelled` and Triad `complete`/`escalated` as terminal, guards Detection Quality `ready`/`evaluating` and Triad `waiting` as nonterminal, and permits explicit abandonment only for offline `queued` and delegation `prepared`. Exact additional regressions include `test_legacy_v2_retention_preview_requires_explicit_migration_without_mutation`, `test_hot_journal_preview_fails_sanitized_without_recovery_mutation`, `test_empty_preview_skips_absent_implicit_default_state_parent`, `test_retirement_holds_64_run_locks_under_constrained_descriptor_limit`, and `test_versioned_payloads_match_bundled_schemas`, alongside the previously named source-head selectors. Documentation merge evidence is tracked in #399. A future live provider or bridge deployment requires its own qualification and does not block this local assessment. Residual-review closure must be recorded in the issue. If the limit is reached, safe compaction requires a separately designed, reviewed, and qualified follow-up. |
| Exact 76-ID reconciliation | Per-ID disposition, evidence, owner, and residual risk, with local claims separated from host and bridge risks. | The pinned 76-row appendix is preserved with explicit inherited disposition anchors; documentation review and merge evidence are tracked in #399. |
| Delivery qualification | Exact PR heads, combined main, installed wheel, and standalone bundle, with security review and remaining risks recorded. | The original three implementation PRs are merged and their recorded reviewed-head wheel, bundle, hosted, and security gates passed. The production reservation-topology finding reopened the capacity slice. Correction PR, exact reviewed head, merge and combined-main revisions, exact-head qualification, documentation merge, hosted/security checks, and review disposition are **PENDING**. The user's independent review of the final integrated residual threat model is an explicit #399 issue-closure gate, not a blocker for already authorized implementation or documentation merges. Live provider or bridge deployment remains future deployment scope rather than a #399 closure gate. Final sealed Daybreak scan evidence is **PENDING** support for the documented model and does not replace the independent human review. |

The five #399 delivery slices are ordered transport, initial reservation,
retention, shared-capacity correction, then threat-model documentation.
Transport PR #400, the original reservation PR #401, and retention PR #402 have
merged. A valid production-topology finding reopened the reservation acceptance
gate and requires the distinct shared-capacity correction slice. Correction PR,
exact reviewed head, merge and combined-main revisions, exact selectors,
local/package/bundle qualification, hosted/security checks, and review
disposition are **PENDING**. Issue #399 records the eventual correction and
documentation merge evidence.
The repository owner has durably authorized that named five-PR delivery sequence under the engineering-review policy. Implementation
security review was recorded before the implementation merges, but it does not
establish independent human code review. Any owner-authorized batch merge that
lacked such review retains a separately tracked retroactive human code-review
item. Residual threat-model findings and their disposition must also be recorded
before issue closure. Independent human validation of the integrated threat model
remains pending as a distinct review item that the user has committed to perform
personally when the final integrated revision is ready. Owner batch authorization,
automated review, CodeQL, Snyk, and hosted conformance substitute for neither
human review. The final threat-model review is not an additional
implementation-merge gate and does not block already authorized implementation
merges, but issue #399 must remain open until the user records the independent
reviewer, date, accepted revision, and disposition of any findings. Issue #399 records the merge and acceptance evidence for
all five slices. Issue #334 has separate acceptance, scenario, distribution,
and review obligations; documentation here does not close them.

The 1,024-tombstone ceiling is an intentional availability-versus-replay-safety
tradeoff implemented at integration revision `55556c1` and retained at interim
review head `e1b0afc`, saved-binding fix `72b7fb0`, and reviewed #402 head
`16ce1f89805596fa8c14bfe79f1f0cb794e9003e` containing hot-journal fix
`6fbb367`, merged as `4436224985df349e83f5e6a4e43f8f15988b7725`.
The implementation checks capacity before adding
new deleting markers, and the two exact-limit regressions named above cover
pre-mutation refusal and crash-state slot accounting.
Fail-closed refusal preserves retired-key replay safety
when the ceiling is reached. Operators must not delete or evict tombstones to
restore capacity; a safe-compaction design must define retained replay evidence,
migration and crash behavior, and exact-revision tests before it can be adopted.

### Final #399 human review packet (draft; correction delivery evidence pending)

This packet is the worksheet for the user's personal, independent review of the
final integrated residual threat model. It is not an approval record. Fields that
can be established before the documentation merge must be replaced from observed
evidence for one exact revision. Values created by that merge, including the
documentation merge and final combined-main revisions, must instead be recorded
authoritatively in issue #399 after merge; embedding them in their own merged
document would create a self-referential revision. Issue #399 must remain open
until the user records the reviewer, review date, exact integrated revision, and
disposition of every finding in that closure record. The separate retroactive
human code-review inventory for owner-authorized merges does not satisfy or
replace this integrated threat-model review.

#### Revision and qualification record

The final human review should proceed in four explicit passes: (1) verify the
immutable source, documentation, and combined-main revisions plus their named
checks; (2) confirm that all 76 pinned SAF-T rows inherit a concrete B1-B9
status, evidence pointer, owner, and residual disposition; (3) disposition the
residual worksheet below without treating automated security tooling as human
validation; and (4) record the reviewer, date, accepted revision, findings, and
closure decision. A merge SHA without its exact selectors, package evidence,
and hosted/security results is not a completed review packet.
The consolidated
[`Correction delivery evidence ledger`](security/SAF_MCP_TRACEABILITY.md#correction-delivery-evidence-ledger)
is the reviewer packet index: every correction-specific cell must be populated
with immutable evidence before the user records the personal disposition below.
Historical #402 evidence remains supporting predecessor evidence and must not be
substituted for correction delivery evidence.

| Evidence field | Exact value required before review disposition |
| --- | --- |
| Shared-capacity correction PR, exact reviewed head, and merged source revision | **PENDING — record immutable identifiers only after correction delivery.** |
| Documentation PR and merged documentation revision | **PENDING — after merge, record the PR and full merge SHA in issue #399; this merged template cannot name its own revision.** |
| Final combined-main revision reviewed | **PENDING — after documentation merge, record the full commit SHA, not a branch name, in issue #399.** |
| Exact-head local qualification | **PENDING — record the full gate, installed-wheel, standalone-bundle, and focused security regression results against the combined revision.** |
| Hosted and security checks | **PENDING — record run/check identifiers, conclusions, and the exact revision each check covered.** |
| Review-thread disposition | **PENDING — record unresolved findings or confirm their reviewed disposition at the exact combined revision.** |
| Capacity-state compatibility | **PENDING — identify the delivered pool/migration schema version and record regressions proving that an existing ready v4 pool remains readable and ready until an atomic next-writer upgrade, while a migrating v4 pool with imported entries but no authenticated v5 progress fails closed before DDL.** |
| Retry authentication and storage races | **PENDING — record exact selectors proving phase-bound authentication across every manifest/upgrade checkpoint, rejection of valid-content mutation and same-path replacement, and fail-closed handling of physical aliases plus new or changed WAL, rollback-journal, and SHM sidecars. Prove that pre-DDL legacy semantic validation rejects a cross-table or cross-column identifier alias when one value is used as a `request_id` in one request/tombstone row and as a `run_id` in another, leaving the captured source and shared-pool bytes unchanged. Separately prove that a genuine hot rollback journal is rejected and preserved without recovery mutation. Name the delivered digest/identity mechanism rather than inferring it from this model.** |
| Captured-image and progress bounds | **PENDING — verify the delivered constants and selectors for no more than 256 stores, 64 MiB per captured database image, 256 MiB total image data, 32 schema objects, 8 MiB individual/cumulative/serialized semantic material, 64 active requests, 1,024 tombstones, one binding record, and 64 KiB per public manifest entry. Record rejection of path/identity changes, hardlink aliases, and new or changed rollback-journal, WAL, and SHM sidecars.** |
| Public mutation and admission preflight ordering | **PENDING — record exact selectors proving that every public mutation path which can reach `_ensure_run_active` authorizes the ready, complete inventory before its reservation connection can open, upgrade, migrate, or use an omitted legacy index. Separately prove that public `retire(..., apply_digest=...)` authorizes that inventory before retirement-progress recovery or plan inspection, and that a rejected digest or plan leaves local and shared-pool bytes and directory entries unchanged. Prove that capacity-bound `TriadWorkflow.start()` fails closed before legacy `create_run` unless shared admission succeeds, while explicitly unbound legacy mode preserves its documented behavior.** |
| SAF-MCP framework snapshot | Registry v2 at `d3d40297c478d2680d315399b6aaf317e5aa15b8` contains 86 unique `SAF-T` identifiers across all profiles and exactly 76 active techniques in the MCP Profile. The live homepage's “80+ Techniques” framework-wide headline, checked 2026-12-15, does not by itself establish a newer MCP Profile count. |

#### B1-B9 disposition worksheet for all 76 pinned techniques

Every row in the 76-technique appendix links to exactly one boundary below and
inherits that boundary's status, evidence, owner, residual, and closure gate.
The reviewer must verify the linked row and boundary together; a boundary label
alone is not a disposition. Source-dependent cells remain **PENDING** until the
correction is delivered and the exact selectors and immutable revision are
recorded.

| Boundary | Inherited disposition for linked SAF-T rows | Evidence to verify at final revision | Risk owner and required residual decision |
| --- | --- | --- | --- |
| B1 — supply, installation, server identity | Partial. Local source/package consistency is assessed; deployment provenance and hostile same-user installation remain residual. | Existing package/bundle evidence plus **PENDING correction exact-head installed-wheel, standalone-bundle, hosted, and security-check identifiers**. | Repository owner owns exact-revision qualification; deployment operator must accept, mitigate, or defer package provenance and installed-host trust. |
| B2 — discovery metadata and content | Partial. The local catalog is fixed and inert; host/model treatment of metadata as instructions is outside the local server boundary. | Existing inventory/validator selectors; no correction-specific source claim. Record the immutable documentation and combined-main revisions. | Repository owner owns catalog integrity; host operator must disposition prompt/data separation before live use. |
| B3 — network, browser, OAuth, transport identity | Out of local scope except host-launched stdio framing. No remote bridge, browser, or OAuth qualification is claimed. | Local stdio contract and transport selectors; no correction selector can establish live endpoint, redirect, DNS, TLS, OAuth, or browser identity. | Deployment owner must require a separate threat model before enabling any remote or browser boundary. |
| B4 — request-to-authority binding | Partial. Closed dispatch exists; checkout-wide admission and replay binding depend on the correction. | Existing dispatch/replay selectors plus **PENDING production four-surface shared-scope, v5 retry, migration, reconciliation, bounded-refusal, public-mutation preflight-ordering, and capacity-bound Triad admission selectors**. | Repository owner owns local binding; host operator owns caller identity and approval. Reviewer must disposition quiescence, non-Git scope, Windows fail-closed behavior, and same-user races. |
| B5 — process, file, secret input | Partial. The reviewed local MCP request schemas and dispatch paths do not expose arbitrary shell commands or caller-selected host paths; installed code, future tools or bridges, and hostile same-user file and process access remain outside that claim. | Existing framing and closed-request selectors plus **PENDING captured-image, exact-schema preflight, physical-alias, and sidecar-race selectors**. | Repository owner owns parser/path bounds; operator must disposition same-user process, private inventory, secret-file custody, and any expanded tool or bridge authority. |
| B6 — responses, peer content, consumer context | Partial. The reviewed local transports apply documented framing, final-response, and sanitized-error controls; exact all-surface and packaged-distribution evidence remains **PENDING**, and successful content can still be sensitive or adversarial. | Existing response-envelope and size selectors plus **PENDING correction selectors and immutable combined-main evidence**. | Repository owner owns response controls; consumer/host owner must disposition prompt injection, truth, log, and downstream-use risk. |
| B7 — enumeration and collection | Covered only for the finite local catalog; live discovery and external private-data collection are outside scope. | Existing finite-inventory selectors; no correction-specific source claim. | Repository owner owns declared catalog disclosure; deployment owner must review any live/private collection expansion. |
| B8 — outbound action, exfiltration, impact | Partial. The reviewed direct local operations do not themselves invoke samples or declare outbound network actions; this does not establish host network isolation, compromised-installation safety, or future bridge/provider behavior. | Existing no-execution and lifecycle selectors; no correction selector establishes deployment network isolation. | Repository owner owns declarations; deployment owner must disposition stdout, logging, network isolation, and bridge/provider exposure. |
| B9 — persistent metadata, memory, model corpus | Partial. Merged retention evidence exists, but checkout-wide capacity, v5 migration/retry, reconciliation, and retirement coupling depend on correction delivery. | Existing #402 retention/tombstone selectors plus **PENDING correction PR/head/merge, four-surface production selectors, v4/v5 compatibility, exact retry, omitted-store refusal on implicit `_ensure_run_active` mutation paths, public-retirement apply-preflight ordering, capacity-bound Triad fail-closed admission, direct-API bounds, intent recovery, retirement ordering, package/bundle, hosted, and security evidence**. | Repository owner owns delivery; operator owns inventory completeness, quiescence, historical roots, backups, and tombstone exhaustion. Before #399 closure, the reviewer must disposition this row and every other remaining B1-B9 residual, not only B9. |

#### In-scope decisions and security boundaries

| Boundary or decision | Review statement and required decision |
| --- | --- |
| #399 scope | The assessed implementation is local COPS source, local stdio MCP transport, and installed package/bundle behavior. A live provider, remote bridge, OAuth/browser flow, or host use of remote metadata as instructions is outside #399 and requires its own deployment-specific review before enablement. It is not a hidden #399 closure gate. |
| Shared reservation scope | The intended limit is one 64-active-request pool per authenticated physical Git checkout across offline, delegation, Detection Quality/Security Logging, and Triad surfaces. Capacity-bound Triad start must fail closed before legacy `create_run` unless shared admission succeeds; explicitly unbound legacy mode remains a distinct compatibility path. The final source revision and regression evidence are **PENDING**. |
| Platform boundary | **Required correction boundary; delivery evidence PENDING.** The intended contract supports shared capacity only on POSIX under the documented owner/mode trust boundary. Native Windows must fail closed until a DACL-backed equivalent is implemented. On POSIX outside Git, physical cwd is the intended scope; root/subdirectory equivalence therefore requires a Git marker or an explicit trusted root. |
| Migration inventory | Migration requires an owner-private, explicit inventory whose paths, identities, capacity-scope mappings, database fingerprints, and canonical digest are reviewed. Apply requires exact-digest retry plus explicit inventory-complete and quiescence attestations. Discovery cannot prove the absence of an undisclosed custom state root. |
| Retry integrity | **PENDING, blocking source gate.** The intended v5 acceptance target captures each legacy database once through a private file-descriptor-bound path, derives byte and semantic digests plus bounded counts from that image, and revalidates database/root/namespace identities and sidecar state before use. Before DDL, bounded semantic validation must reject a cross-table or cross-column identifier alias where one value is a `request_id` in one legacy request/tombstone row and a `run_id` in another; the rejection must leave both the captured source and shared-pool bytes unchanged. An ordered digest-bound manifest must be durable before local upgrade; per-store progress must authenticate original and upgraded identity/content, original version, stable legacy creation time, expected v4 semantics, and import state. Every exact-digest retry must validate manifest/progress/import agreement before mutation or `ready`, rejecting missing, extra, reordered, or tampered progress, valid-content mutation, same-path replacement, physical aliases, and new or changed rollback-journal, WAL, or SHM sidecars. A genuine hot rollback journal must be rejected and preserved without recovery mutation. A migrating v4 pool with imported entries but no authenticated v5 progress must fail closed before DDL; an existing ready v4 pool must remain readable and ready until an atomic next-writer upgrade. Empty-inventory lost-ack compatibility must also be proven. Once `ready`, an exact retry may return the durable receipt after an authenticated legitimate local write. Pin the delivered schema, mechanism, constants, correction commit, and exact public regressions here before review; this acceptance target is not a claim that v5 was delivered. |
| Quiescence and same-user mutation | Quiescence is an operator attestation, not an enforced writer fence. Owner-private inventory and state reduce exposure but do not prevent a same-user process from racing mutable paths. The reviewer must explicitly accept, reject, or defer this residual and name a next-review trigger. |
| Pending-intent recovery | **Required correction contract; delivery evidence PENDING.** Old shared pending intents must be listed through a bounded, authenticated, read-only plan and promoted or reclaimed only by exact-digest, explicitly quiesced reconciliation. They must not expire automatically. |
| Retirement and replay safety | **Required correction contract; delivery evidence PENDING.** Every public mutation path that can reach `_ensure_run_active` must authorize the ready, complete inventory before a reservation connection can open, upgrade, migrate, or use an omitted legacy index. Public `retire(..., apply_digest=...)` must perform that authorization before retirement-progress recovery or plan inspection, so a rejected digest or plan leaves local and shared state unchanged. After authorization, retirement must publish freed shared capacity atomically and retain replay evidence. The 1,024-tombstone ceiling fails closed before mutation. There is no automatic compaction, eviction, or retired-key reuse; any compaction scheme requires a separately designed, reviewed, and qualified migration. |
| Private data and operational evidence | Local controls do not prove deployment IAM, endpoint identity, log redaction, backup custody, restore behavior, or private-data lifecycle. Those remain operator/deployment responsibilities and must be reviewed before relevant live use. |

#### Prioritized residual-risk disposition

The reviewer must give every row an explicit disposition. `Blocking` means the
revision cannot be accepted for #399 closure; `accept` and `defer` require an
owner plus an expiry or concrete next-review trigger.

| Priority | Residual or open control | Default status before final evidence | Owner and next-review trigger |
| --- | --- | --- | --- |
| P2 | Exact-digest migration retry could otherwise accept a structurally valid same-path replacement, content mutation, or changed SQLite sidecar state after a durable local upgrade. Legacy preflight also risks evaluating an attacker-controlled generated-column expression during semantic capture, creating a CPU or memory exhaustion path before a bounded result is available. | **Blocking / PENDING source correction and regression evidence.** Require exact validation of the expected legacy schema before any content query, rejecting generated or virtual columns and unexpected tables, indexes, triggers, views, or expressions. | Source owner; re-review at the correction merge and on any migration-manifest, pool-schema, upgrade, schema-validation, path-binding, or SQLite journal-mode change. |
| P2 | An implicit public mutation guard can reach `_ensure_run_active` and open, upgrade, migrate, or use an omitted legacy reservation index before inventory refusal. Public retirement apply preflight can likewise inspect progress or plans before rejecting an unauthorized or mismatched apply request. | **Blocking / PENDING source correction and regression evidence.** Require complete ready-inventory authorization before either local access path, and prove rejected mutation and retirement requests preserve local and shared-pool bytes and directory entries. | Source owner; re-review at correction merge and whenever public mutation routing, reservation connection setup, retention preflight, inventory authorization, or legacy migration changes. |
| P2 | Capacity-bound `TriadWorkflow.start()` can otherwise bypass shared admission through legacy `create_run`, allowing repeated starts to create unmetered runs when no ready pool exists. | **Blocking / PENDING source correction and regression evidence.** Require bound mode to fail closed before `create_run` unless shared admission succeeds, while separately proving that explicitly unbound legacy mode retains its compatibility behavior. | Source owner; re-review at correction merge and whenever Triad construction, binding, admission, or start routing changes. |
| P3 | A same-user process can race an inventory path or write during operator-attested quiescence because no mandatory writer fence exists. | **Residual; reviewer disposition required.** | Operator and storage owner; re-review if inventory custody, locking, writer topology, or trust identity changes. |
| P3 | Native Windows lacks the POSIX private-state and physical-scope trust controls. | **Fails closed; no Windows support claim.** | Platform owner; re-review before enabling Windows shared capacity or adopting DACL-backed verification. |
| P3 | Non-Git POSIX scope is physical cwd and may split quota between root and subdirectory invocations. | **Documented residual; reviewer disposition required.** | Operator; re-review before non-Git production use or an explicit-root feature. |
| P3 | Tombstones have finite 1,024-record headroom and cannot be deleted automatically without weakening retired-key replay safety. | **Fail-closed availability tradeoff; no bypass.** | Store owner and operator; design review required before compaction, eviction, or anticipated exhaustion. |
| P3 | Live hosts, providers, bridges, redirects, OAuth/browser flows, remote metadata-as-instruction, and private-data handling are not established by local fixtures. | **Outside #399; separate deployment review required before use.** | Deployment owner; trigger on the first proposed live integration or capability expansion. |
| P3 | A security-plugin scan is evidence only for the exact revision, configuration, environment, scan identifier, result, findings, and disposition recorded for that run. Availability or a run in one environment does not establish coverage elsewhere, and automated scanning does not replace the user's independent residual review. | **Final Daybreak scan identifier, exact revision, result, findings, and disposition are PENDING; do not infer completion from capability availability.** | Repository owner; seal the final scan evidence after source delivery and re-review when scan policy, configuration, or covered revision changes. |
| P3 | Package provenance, private-state custody, and hostile same-user isolation are assumed rather than proven by local source, wheel, bundle, or hosted conformance checks. | **Deployment assumption; reviewer disposition required.** | Package/deployment operator; re-review on distributor, signing, installation, user boundary, or state-location change. |
| Process | Some owner-authorized batch merges may not yet have retroactive independent human code review. | **Track separately; do not claim independently human-reviewed code.** | Repository owner; record reviewer, revision, findings, and disposition in the review-coverage inventory. |

#### User review and disposition record

| Review field | Recorded value |
| --- | --- |
| Reviewer | **PENDING — after source and documentation merge, the user has stated that they will personally review the final integrated residual model; record the reviewer in issue #399. This gates issue closure only and does not block the already authorized PR merges.** |
| Review date | **PENDING — record in issue #399.** |
| Exact integrated source/docs revision accepted | **PENDING — record the post-merge full SHA in issue #399.** |
| Evidence packet revision | **PENDING — record the immutable threat-model link at the reviewed full SHA in issue #399.** |
| Overall decision | **PENDING — record in issue #399 one of: block closure; accept the exact revision with recorded residuals; or require named fixes and repeat review.** |
| Open blockers and required follow-up | **PENDING — list every blocker or deferred residual with its owner, review-by date or trigger, and required closure evidence.** |

Record each finding using this template; do not collapse findings into an
unqualified overall approval:

| Finding or residual | Decision (`fix`, `accept`, `defer`, or `out of scope`) | Rationale | Owner | Expiry or next-review trigger | Exact evidence |
| --- | --- | --- | --- | --- | --- |
| **PENDING** | **PENDING** | **PENDING** | **PENDING** | **PENDING** | **PENDING** |

At minimum, the final worksheet must contain distinct dispositions for
phase-bound retry and legacy-pool compatibility; operator-attested quiescence
and historical-root completeness; the 1,024-tombstone/no-compaction boundary;
POSIX, non-Git, native-Windows, physical-alias, and SQLite-sidecar limitations;
live provider/bridge/OAuth/prompt/private-data scope; plugin-scan coverage; and
same-user storage plus package-provenance assumptions. Grouping is acceptable
only when one owner, rationale, expiry, trigger, and exact evidence apply to
every grouped residual.

Before presenting the packet for final review, replace every pre-merge evidence
placeholder, verify the retry-integrity correction and named regressions at the
exact source head, and reconcile every open review thread. After the documentation
merge, record the documentation merge SHA, final combined-main SHA, immutable
threat-model link, distribution evidence, reviewer/date, and every finding's
disposition in issue #399. A nonblocking outcome still requires the user's
recorded review; it must never complete automatically. Keep issue #399 open until
that authoritative closure record is present. Retain the separate retroactive
code-review item until its own human review record is complete.

The separate MCP configuration validator and approved worker/laboratory fixtures
have different trust and authorization boundaries. `cops/mcp_validation.py`
accepts bare PATH-resolved stdio commands and HTTPS destinations after basic
scheme/hostname checks; it does not pin executable provenance or constrain
resolved private/link-local destinations. It is configuration validation, not
runtime enforcement. The planned Linux worker is contract and fixture evidence
in this checkout, not an implemented Python sandbox. Those local synthetic
tests do not establish remote OAuth, browser, DNS, redirect, TLS, live provider,
or independent host-isolation guarantees. Re-evaluate the SAF-MCP crosswalk
when one of those capabilities becomes supported. Current source and tests
establish the specific controls above; they do not complete the separate
independent human threat-model validation item.

## STRIDE and privacy coverage

| Category | Review obligation |
| --- | --- |
| Spoofing | Verify user/service/endpoint identity and binding to effective resource; reject stale/replayed authorization. |
| Tampering | Protect source, state, imported records and generated artifacts; test races and malformed input. |
| Repudiation | Record bounded, redacted action and review evidence with revision and actor; protect audit access. |
| Information disclosure | Trace secrets/private data through storage, logs, exports, backups and external recipients. |
| Denial of service | Bound input size, concurrency, retries and time; test dependency failure and recovery. |
| Elevation of privilege | Inventory tool/subprocess, filesystem, cloud and release privileges; deny unauthorized capability expansion. |
| Privacy | Confirm purpose, consent, minimization, retention/deletion and provider handling before real private data use. |

These obligations apply to each flow above. A component without a given surface
must record why the control is inapplicable; absence of evidence is not a pass.

## Security operations and open questions

Before real deployment or expanded capability, assign named human owners and
confirm effective identity/IAM, endpoint and network exposure, secret storage and
rotation, private-data lifecycle, dependency provenance, release authority and
resource limits. Record deployment/version-specific evidence and unresolved gaps.
Define redacted detection signals for rejected authorization, unexpected endpoint
changes, repeated parse failures and resource exhaustion where applicable. Keep
incident evidence access restricted. Document credential revocation, containment,
recovery owner, backups and restore validation; do not execute live destructive
or paid operations without their existing authorization.

Validate threats with synthetic negative tests and bounded local fixtures first;
use authorized integration/live checks only where needed and identify their
actual operating scope. A passing static/local test does not establish hosted,
packaged, cloud or physical-device assurance. Security findings discovered during
validation need reproducible evidence and separate tracked remediation.

## Maintenance and human acceptance

Update this model alongside changes to any listed asset, flow, recipient,
permission, parser, dependency, build or deployment assumption. Review at each
release and quarterly; record next review date when a human accepts the baseline.
Use [Engineering review policy](ENGINEERING_REVIEW.md) for reference frameworks,
checkpoint commits and exact-revision approval, and
[Review coverage](security/REVIEW_COVERAGE.md) for the outstanding retroactive
inventory. Human reviewer/date/accepted revision: **pending**. No residual risk is
accepted by this initial document.

## Raw forensic import abuse cases

For `raw-forensic-image/v1`, an attacker may substitute a file, redirect an
ancestor through a symlink, submit a FIFO/device, exhaust memory, forge custody,
or induce private content in an error. Descriptor-relative no-follow opens,
regular-file checks, bounded streaming, stable source identity and supplied
SHA-256 checks, strict opaque metadata, and content-free errors address these
cases within the local process boundary. Correction tests replace and modify
sources during reads and reject malformed or unbound custody. The laboratory
imports actual acquired files and rejects tampered copies. Caller-supplied
digests and authority references remain unauthenticated; compromised same-user
processes, malicious storage, native capture, and image-content analysis need
separate controls. These tests do not close independent human review.

## Typed network prediction boundary

Untrusted firewall and Kubernetes exports can omit a permissive rule, include
unsupported policy semantics, or exhaust selector work. Typed inputs require a
complete inventory assertion, bounded lists and a comparison budget. Unsupported
semantics fail closed to unknown. This assertion is not independently authenticated.
Flow denial requires explicit, fresh evidence; absence and contradictory records
remain unknown. DNS comparisons use exact address sets within TTL. Offline parsing
never resolves names, contacts targets, installs policy or consumes authorizations.

## Local cryptographic trust boundary

Certificate and JWT artifacts can substitute trust anchors, duplicate key IDs,
include private keys, expand parsing work, or manipulate time and client identity.
The registered verifier bounds bytes, chains and key sets; rejects ambiguous keys
and unsupported algorithms; requires explicit trust and assessment time; and uses
a pinned cryptographic library. Client certificates also require an explicit
fingerprint allowlist. The verifier returns derived fingerprints and fixed
status and reason codes. The adapted report also includes supplied artifact IDs
and evidence digests.
Caller-supplied trust and clocks are not authenticated, and local acceptance does
not establish revocation status or deployed behavior. No token-controlled URL,
issuer discovery, AIA or revocation endpoint is fetched. Correction tests and
real ephemeral TLS/JWT services cover rejection and corrected acceptance.

## Kubernetes containment acceptance

A substituted image, ambient cluster context, namespace replacement, unrelated
telemetry or cleanup failure could produce misleading containment evidence.
The fixed adapter permits only pinned publisher images, never reads kubeconfig,
validates the node configuration, binds namespace UID and resolved scope to
single-use ActionPlans, and checks nonce-correlated HTTP plus successful policy
create/delete audit records. Bounded exports omit identities and request bodies.
All three lifecycle cases must restore connectivity and remove owned resources.
Malformed isolation evidence and incomplete composite case sets fail closed.
The privileged node shares the Docker kernel; use a dedicated disposable VM.
Compromised publisher images, a hostile daemon, other CNIs and production clusters
remain outside the tested boundary. Independent human security review is pending.

## Integrated CVE evidence binding

The synthetic query endpoint previously interpolated arbitrary submitted input.
Its vulnerable profile now selects a constant SQL statement only for the reviewed
attack seed and parameterizes every other value. Tests reject alternate SQL
programs while preserving actual vulnerable/corrected SQLite and HTTP outcomes.
Static scanner examples are explicit, separately hashed source text and are never
executed. The acceptance gate requires their supported assessment and exact
provenance independently of runtime evidence. The intentional seed still exposes
synthetic objects inside the disposable laboratory; it is not a general SQL
injection target or evidence about production applications.

Untrusted inventory, runtime and control records could falsely claim a corrected
or unreachable dependency and suppress remediation. The shared matcher requires
a complete well-formed inventory, exact advisory component identity, timestamped
execution references and positive invocation counts. Controls additionally bind
the advisory ID. The laboratory emits these records at actual query execution.
`tests/test_cve_evidence_binding.py` and the integrated service suite reject
unrelated identities, malformed entries, missing observations and unbound
controls while verifying vulnerable/corrected HTTP outcomes. Offline source
authenticity and semantic truth remain operator responsibilities; no negative
observation establishes non-exploitability. Production advisory and version-range
resolution remain outside this synthetic contract.

## Consent correlation abuse cases

Untrusted export flags could nominate an unrelated grant or falsely clear a
partial tenant export. Exact tenant, grant, client object and application IDs
prevent cross-identity joins; unique records and complete, timestamped collections
prevent missing evidence from clearing an assessment. Existing plan digests bind
configuration and prior output before authorization. The disposable service checks
the target tuple and independently preserves a benign grant. Tests cover
cross-tenant, stale, conflicting, incomplete, duplicate and malformed records,
wrong-target HTTP rejection and unchanged source evidence. Producer assertions
and production Graph semantics remain outside this synthetic service boundary.

## Exposure correlation abuse cases

Untrusted imports could substitute a clean route, stale authentication result or
different DNS address for an exposed endpoint. The shared assessor requires exact
endpoint joins, explicit completeness, unique records and in-window references;
redirects, denied authorized access and partial collections remain insufficient.
The fixed DNS lab rejects altered wire responses and has no forwarding path.
Tests cover wrong host/port/scheme/path/address, stale and duplicate evidence,
DNS corruption, timeout and address change. Early failures must stop the workflow
before authentication and restore services. Actual corrected and vulnerable HTTP
requests establish only the fixed laboratory policy, not production coverage.

## Synthetic package installation abuse cases

Package installation could execute untrusted build code, resolve external
dependencies or retain a worker after cancellation. The adapter accepts only two
registered profiles, generates reviewed pure-Python wheel contents, and uses a
pinned pip with no index, no dependencies, binary-only input and required hashes.
Installed source must match the generated module digest before execution. A
deliberately altered wheel must fail installation. Each fixed worker has bounded
output and a deadline; cleanup kills and reaps its process group and removes the
temporary root. Tests also reject unsupported prerequisites and mismatched runtime
nonces. The strict container gate supplies network isolation; installer flags and
version checks alone cannot establish it. Arbitrary package execution, hostile
interpreters/installers and production registries remain outside this adapter.
Independent human security review is pending.

## Issue 100: Web API worker qualification boundary

Untrusted descriptions, redirects, DNS answers, session data and remote responses
can attempt to expand destination scope, substitute identity, leak credentials or
obscure an uncertain remote effect. The [worker qualification contract](../specs/issue-100-worker-qualification.md)
requires exact approval and scoped typed egress, post-approval credential resolution,
independent Linux isolation tests, redacted evidence and cleanup receipts. Its
integration, production isolation and exact-revision human security review remain
to be verified; a local loopback result does not establish those boundaries.

## Squad contributor coordination (2026-11-20)

Scope: `.squad/`, all-client agent adapters and pinned Squad CLI 2.0.0 MCP launch
configuration. Source provenance: github/squad, published as
`@bradygaster/squad-cli`. This adds a developer-tool supply-chain and local state
boundary, not security-plugin execution authorization. npm lifecycle scripts are
disabled on configured launches; transitive versions are not locked, and package
code still executes with host-granted filesystem/network access.

Abuse cases include malicious issue text expanding worker scope, generated
instructions bypassing launch preflight, concurrent work overwriting another
worker, false checkpoint/merge claims, and MCP state writes exposing secrets or
persisting hostile directives. Root-policy precedence, bounded workboard tasks,
separate worktrees, coordinator-owned state/integration, inspected staged diffs,
secret-free state, retained host approvals and validation at the integrated
revision mitigate these risks. These are instructions, not a sandbox boundary.
The generated hosted triage/assignment workflows remain inactive outside the
Actions directory; no credentials or remote-worker authority are provisioned.

Validation: repository checks and configuration inspection cover this setup;
end-to-end multi-client dispatch, timing adherence and independent human review
remain unverified. Owner: repository maintainer. Reassess on Squad upgrades,
permission changes, hosted workflow activation or new state backends. See
[Squad workflow](SQUAD.md) for operation and recovery.

### Dependency update review: pytest-bdd and CodeQL

The pytest-bdd minimum increase to 9.0.1 affects contributor testing, and the
CodeQL action update to 4.39.5 retains full commit SHA pins in both analysis
jobs. These changes add no new trust boundary or data flow; dependency supply
chain and CI execution risks remain covered by the existing dependency and
release provenance cases. Validate the test suite and hosted CodeQL jobs at
the updated commit; independent human threat-model validation remains pending.

### Shared harness skills

Five clients can read the same project skills. Treat a change to any shared
launcher as executable code affecting all five. Prepare a trusted, quiescent
project, inspect the diff and check the result before opening clients.
Keep project writers exclusive during setup. Preflight and rollback protect
against conflicts and ordinary errors. They cannot protect against another
process racing filesystem updates or an interrupted system. Recover into a
fresh directory after an interruption. Verify server registration, privileges
and native discovery separately. Never infer consent from a client directory.
