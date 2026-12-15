# Existing-code human review coverage

Baseline commit: `42cb017012934839702ce0b939a5cbc9193271ea`. Status: initial inventory; no completed human
review is asserted. Scope includes all tracked first-party code, infrastructure,
CI, agent instructions and build/release tooling, including paths outside the
subsystem rows below. The maintainer must expand rows to exact file inventories;
these subsystem entries are prioritization, not proof of exhaustive review.

| ID | Scope | Status | Human owner | Deadline |
| --- | --- | --- | --- | --- |
| R1 | Plugin source → validators/generator → marketplace → installed agent and all implementing code/configuration/tests | Pending independent human review | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R2 | Operator decision → approval store → tool execution and all implementing code/configuration/tests | Pending independent human review | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R3 | Cloud integration → remote API / telemetry → agent and all implementing code/configuration/tests | Pending independent human review | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R4 | Canonical hunt skills → generated host adapters and all implementing code/configuration/tests | Pending independent human review | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-CI | All CI, dependencies, packaging, release, scripts and agent/tool authority | Pending independent human review | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-MODEL | Model catalog parser and advisor (`cops/routing/model_advisor.py`), both route CLIs, model-routing skills, issue preflight policy and associated tests | Pending independent human review | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-LAB | `cops/laboratory/**`, laboratory CLI and schemas, scenario-laboratory skill, and focused tests for durable evidence, atomic authorization replay, post-dispatch recovery, and cleanup/result binding | Pending independent human review | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-RUN | `cops/orchestration_store.py`, orchestration-run and MCP-response schemas, run-store spec and focused tests; checkout isolation, private SQLite storage, evidence integrity and no-dispatch boundary | Pending independent human security review of the exact revision | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-TRIAD | `cops/triad_workflow.py`, Triad workflow spec and unit/BDD acceptance; closed result bindings, bounded revision replay, objection retention, authorization-expansion escalation and installed-wheel recovery | Pending independent human security review of the exact revision; actor labels are not authenticated and completion grants no execution authority | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-HEADLESS | `cops/triad_operations.py`, `cops/triad_cli.py`, `cops/triad_mcp.py`, Triad lifecycle changes, CLI route, local stdio MCP framing, private idempotency reservation, headless spec, subprocess/BDD acceptance and wheel smoke for #334 | Independent agent security review and exact-revision evidence to be recorded in the PR; independent human review remains pending. Same-user caller isolation and role authentication are not provided; no execution authority is granted. | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-STATELESS-TOOLS | Stateless 19-operation registry and assessment/SOC/work engines, `tools` CLI route, local stdio MCP, schemas, headless spec, tests, and public/security documentation for issue #334 PR1 | Pending independent human security review of the exact integrated revision. Local deterministic evidence does not establish installed-wheel or live-provider qualification, source authenticity, same-user isolation, or execution authority. Catalog skill references are source-provenance labels, not runtime path guarantees. PR2 durable run/delegation controls and PR3 feature inventory are not included. | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-HEADLESS-RUN-DELEGATION | `cops/orchestration_store.py`, PR2 lifecycle service and registry changes, runtime configuration, `tools` CLI and local stdio MCP adapters, lifecycle schemas/specs/docs, and focused store/lifecycle/wheel acceptance for issue #334 PR2 | Pending independent human security review of the exact integrated revision. Automated source and installed-wheel evidence may establish bounded offline dispatch, one-RunStore claim/cancel/recover fencing, terminal-slot preservation, bounded runtime-snapshot drift rejection, private local storage and CLI/MCP restart behavior only in tested environments. The snapshot is not complete installed-environment attestation. This evidence does not establish authenticated peer identity, same-user isolation, native host integration, live-provider qualification, external execution authority, or PR3 standalone export. Specialist, skill, operation, scope and actor values remain untrusted labels. | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-HEADLESS-INVENTORY-EXPORT | Generated feature and operation catalogs, four operation schemas, 23 package manifests, inert `cops.features.list`/`cops.features.info`, standalone exporter and launcher, bundle manifest, issue #334 PR3 docs/specification, and focused generator/distribution acceptance | Pending independent human security review of the exact integrated revision. Automated evidence may establish the closed 28-operation, 273-feature-row and 23-package inventory, explicit unresolved declarations, `package_feature_complete: false`, deterministic export, and pre-import consistency checks only in tested source/wheel environments. Co-located hashes and POSIX modes are tamper/consistency evidence, not source provenance or authenticity; Windows mode protection depends on operator-managed ACLs. No authenticated transfer, hostile same-user isolation, native/live qualification, external execution authority, or owner approval of the proposed retired-execution scope amendment is established. | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-PLAYBACK | Catalog demo declarations, `cops/portable.py`, package playback entry points and documentation, declared-input staging, sanitized dispatch evidence, Git configuration isolation, temporary artifact cleanup, retry-count assertions, Attack Path Windows handle-based I/O, and source/export semantic acceptance tests | Pending independent human review | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-VENDOR | SOC investigation workbench Sentinel snapshot, `vendor-lock.json`, synchronization and validation boundary, and focused tests | Pending independent human review | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-DQ-HEADLESS | General operations declaration, CLI and stdio MCP, Detection Quality lifecycle and evaluator, shared run-store changes, private reservations and process locks, replay and cross-transport acceptance for #361; typed specialist assignment, exact return oracle, claim fencing and installed-wheel acceptance for #362; shared coordinator extraction, Logging Advisor adapter, two synthetic contexts, three-claim budget, cancellation reasons and recovery acceptance for #363 | Independent agent review identified and drove a regression for report-detail substitution; exact-revision review evidence belongs in the PR. Independent human review remains pending; same-user isolation, independent specialist identity, production detection qualification and production logging coverage are not established. | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-DQ | Detection Quality request selection, Copilot tool and run ID handling, evaluator dispatch, checkpoint integrity and verified fixture report | Pending independent human review | Maintainer assignment pending | Before affected release |
| R-ORCH | Canonical orchestration profile, `cops/orchestration_adapters.py`, four generated host operator agents, 27 Copilot specialist projections, CLI integration, docs and acceptance tests for issue #385 | Pending independent human security review of the exact revision; generated instructions grant no new runtime authority | Maintainer assignment pending | Before affected release |
| R-REST | All remaining tracked first-party files; enumerate and reconcile against Git inventory | Pending independent human review | Maintainer assignment pending | First pass within 90 days |
| R236 | Foundry Agent Harness signed MCP authorization batch, peer/target fixtures, bounded JSON, canary evidence, portable integration, contracts and tests for issue #236 | Pending independent human security review of the exact revision before delivery, as required by issue #236; batch merge authorization does not waive this gate | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-EXPANSION | Routing features/classifier and context/preview, workflow contracts/runtime and purple-team rules, artifact assessors, raw forensic import/shared descriptor file boundaries, and API replay, report exporters, service laboratories, playbook generation and portable runtime vendoring, with associated schemas, catalog, fixtures and tests | Pending independent human security review of the exact integrated revision | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-WEBSOCKET | `cops/web_api/websocket.py`, shared pinned TCP/TLS/deadline and approval integration in `replay.py`, budget/metrics models, vendored equivalents, offline/acceptance gate separation and WebSocket fixtures/regressions | Pending independent human security review of the exact integrated revision | Maintainer assignment pending | Before affected release; triage within 30 days, first pass within 90 days |
| R-SAFE-MCP | All local MCP surfaces, the SAFE/SAF-MCP assessment in `docs/THREAT_MODEL.md`, and the 76-item `docs/security/SAF_MCP_TRACEABILITY.md` crosswalk at COPS source baseline `0045a67b6450a6662d65f89a49462c36d1118e70`, initial docs revision `e54a6a9b6e9290f989f7b9a1fbdfdae69b949bba`, issue #399 integration revision `55556c1ccdbd8fc72848c83522623c6a3cb403e3`, predecessor retention review head `e1b0afcc1fee7efd6ee240e59167143d9e96c08b`, saved-binding fix `72b7fb05da407b5ff4b70188f247dd7ba9a31dd4` (delivery cherry-pick `930b086`), hot-journal fix `6fbb367cc6ff8d87f5db5fdca39b77b5c17da79f` (delivery cherry-pick `16ce1f8`), retention merge `4436224985df349e83f5e6a4e43f8f15988b7725`, transport merge `06a1c15c9a88dc568b9cf6a1e6409f868cd7498d`, capacity merge `5e7c84cdd9451ef357972442960d46b0394eb6f5`, the required shared-capacity correction delivery, and SAF-MCP registry v2 revision `d3d40297c478d2680d315399b6aaf317e5aa15b8` | Source-based exact-set reconciliation is documented, including per-ID inherited evidence, owner, residual and closure gates plus upstream maturity and local/host/bridge boundaries. PR #400 merged bounded framing. PR #401 merged an atomic 64-row cap and replay-before-rejection within one `RunStore`; its named tests use one store with namespace-like prefixes and do not establish shared production topology. The PR #401 production baseline resolved offline/delegation, operations, and Triad to separate reservation indexes. The required correction contract calls for shared physical-checkout scope, explicit recoverable census/migration, operator-attested inventory including explicit empty inventory, crash-pending intent reconciliation, retirement ordering, direct-API bounds, and public-entrypoint regressions; it is not delivered evidence. Correction PR, exact reviewed head, merge and combined-main revisions, exact selectors, local/package/bundle qualification, hosted/security checks, and review disposition are **PENDING**. Integrated source also implements operator-only retention; there is no MCP retention method, and retention PR #402 merged from reviewed head `16ce1f89805596fa8c14bfe79f1f0cb794e9003e`; documentation merge evidence is tracked in #399. The interim source head discovers existing offline and public lifecycle roots by default, skips a valid absent optional XDG parent, creates no state directories for an empty dry-run, freezes one reservation snapshot against concurrent inserts, applies each reservation through its saved snapshot, classifies public IDs from persisted evidence, checks the persisted delegation version, uses an integer cutoff, and recovers the evaluation lock after a quarantine rename crash. It also leaves legacy reservation schema v2 and a hot reservation rollback journal unchanged during sanitized dry-run rejection, leaves a clean fresh HOME untouched, retires all 64 candidates with `RLIMIT_NOFILE=256`, and validates `idempotency_expired` against the bundled public response schema. Saved admission replay preserves terminal Detection Quality and Security Logging classification across runtime snapshot upgrades and rejects tampering as `verification_failed`. Nonrecovering preview and apply preflight preserve genuine hot run database and rollback-journal bytes, existence, and directory entries while ordinary reads retain recovery. The saved-binding handoff reports eight focused cases passing plus Ruff and plan validation; the hot-journal handoff reports 35 retention, 17 store, and seven BDD tests passing. The retention boundary uses at most 1,024 durable tombstones, refuses before mutation at the limit, counts a crash-state `deleting` row against the ceiling, preserves `idempotency_expired` without eviction, and requires a separately reviewed safe-compaction follow-up. Named exact-limit regressions and cross-surface classifiers cover Detection Quality `completed`/`cancelled`, Triad `complete`/`escalated`, guarded nonterminal states, and explicit abandonment only for offline `queued` and delegation `prepared`. The 533.8-second exact-head local full-profile gate passed, including installed wheel, standalone bundle, 80% coverage, Ruff, and audit. Hosted suite `49395668594` passed Headless conformance, Linux, macOS, Windows, lab, SBOM, and validate; current-head CodeQL/security and Snyk also passed. These retention gates do not qualify the pending capacity correction delivery. All 11 review threads were resolved before merge, with no current-head Codex review response. Documentation merge evidence is tracked in #399; live provider or bridge qualification remains a separate future-scope review. Final sealed Daybreak scan evidence (scan identifier, exact revision and configuration, environment, result, findings, and disposition) is **PENDING**; capability availability alone is not scan evidence. Residual disposition is recorded before issue closure. | Repository owner / COPS Squad lead as named by #399; no individual assignee recorded. Deployment operators own host, backup, bridge and consumer residuals. | The owner-authorized named five-PR delivery sequence records implementation security review before each merge but does not establish independent human code review. Retroactive human code review remains pending for any batch merge that lacked it. That review record is separate from the user's final independent review of the integrated residual threat model. The correction delivery evidence, documentation merge evidence, and recorded residual disposition are required for issue closure. Issue #399 remains open until the user personally reviews the final integrated revision and records the reviewer, date, accepted revision, and disposition of any findings. |

| R-SAFE-MCP-RESIDUAL | Final integrated SAFE/SAF-MCP residual threat model in `docs/THREAT_MODEL.md` and the 76-item worksheet in `docs/security/SAF_MCP_TRACEABILITY.md`, pinned to the combined implementation-and-documentation revision after both deliveries merge | **Pending** the user's independent human validation. Automated security review, CodeQL, scanners, tests and hosted checks are supporting evidence but do not satisfy this review. This pending validation does not block the already authorized implementation or documentation merges; it is the remaining issue #399 closure gate. | User / repository owner; personal review is confirmed but not yet performed | After implementation and documentation merge, and before issue #399 closure. Record reviewer, date, exact combined-main revision, residual dispositions and any blocking findings. |

The required R-SAFE-MCP correction places the shared pool
under the canonical operations state home while deriving one capacity scope
from the canonical authenticated physical Git checkout root across all four
public surfaces. The production `RunStore.checkout_dir` namespace uses that same
root; offline and delegation retain `INSTALLATION_ROOT` only as a distinct
runtime-evidence input. On POSIX, outside a Git worktree, an installed wheel
may use physical cwd; root/subdirectory equivalence requires a Git marker or an
explicit root. Native Windows is unsupported for this shared-capacity path and
fails closed because its private-state and Git-scope trust checks do not yet
provide a DACL-backed equivalent to the POSIX owner/mode boundary. Delivery
also requires a fail-closed census and recoverable
migration of existing indexes, quiescence of old writers, operator-attested
inventory for historical custom offline roots including explicit empty
inventory, and visible, authorized reclamation of crash-pending shared admission
intents. The required operator contract uses private explicit inventory,
digest-bound migration with completeness and quiescence attestations, and
digest-bound reconciliation with an absolute scope, cutoff, and quiescence
attestation. Preview is noncreating and nonrecovering; pending intents do not
expire automatically. The correction must refuse admission and
retirement when a known legacy store is omitted from inventory and must enforce
item, byte, path, and work bounds in direct APIs. Public retirement must preflight
the pool before local migration/recovery, reserve whole-batch tombstone headroom,
persist a crash-recoverable retiring intent and authenticated per-entry progress,
write each local tombstone before its matching slot release, and report success
only for the complete batch. An exact same-digest `retire` retry must resume that
progress without double release; admission-intent `reconcile-capacity` must not
discard retirement progress. Missing, inconsistent, or known-incomplete state fails closed
without pool or local mutation. Quiescence is operator attestation, not a same-user
writer fence. Every public mutation path that reaches `_ensure_run_active` must
authorize the ready, complete inventory before its reservation connection can
open, upgrade, migrate, or use an omitted legacy index. Public retirement apply
preflight must authorize the same inventory before retirement-progress recovery
or plan inspection. Capacity-bound `TriadWorkflow.start()` must fail closed before
legacy `create_run` unless shared admission succeeds; explicitly unbound legacy
mode remains a separately tested compatibility path. Exact source and regression
evidence for these three public-path controls remains **PENDING**. Required
regressions in `tests/test_orchestration_shared_capacity.py`,
`tests/test_orchestration_capacity_migration.py`, and
`tests/test_orchestration_capacity_crash_recovery.py` must exercise these
source semantics; their exact selectors and results remain part of the pending
correction evidence. Correction PR, exact reviewed head, merge and combined-main
revisions, exact selectors, local/package/bundle qualification,
hosted/security checks, and review disposition are **PENDING**; this section
does not present provisional source as delivered evidence.
The final correction repin must additionally name the delivered
capacity-state/migration schema and identity/digest mechanism. Evidence must
prove that an existing ready v4 pool remains readable and ready until an atomic
next-writer upgrade, while a migrating v4 pool with imported entries but no
authenticated v5 progress fails closed before DDL. It must also cover ambiguous
or interrupted legacy migration state, phase-bound lost-ack retry,
valid-content mutation, same-path replacement, physical aliases, and new or
changed WAL/rollback-journal/SHM sidecars, while separately proving that a genuine
hot rollback journal is rejected and preserved without recovery mutation.
Proposed v5 behavior is not review
evidence until an exact source revision and named regressions establish it.

For R-SAFE-MCP, reviewed PR #402 head
`16ce1f89805596fa8c14bfe79f1f0cb794e9003e` merged as
`4436224985df349e83f5e6a4e43f8f15988b7725`. Its 533.8-second local full-profile
gate passed, including installed-wheel, standalone-bundle, 80% coverage, Ruff,
and pip-audit checks. Hosted suite `49395668594` passed Headless conformance,
Linux, macOS, Windows, lab, SBOM, and validate; current-head CodeQL/security and
Snyk checks also passed. All 11 review threads were resolved before merge, with
no current-head Codex review response. Post-merge main workflows passed at
`4436224`: repository checks `49396709302`, security/quality `49396709335`,
CodeQL `49396709349`, and docs site `49396709425`. Documentation merge evidence and residual disposition are tracked in #399.
Live provider/bridge deployment qualification remains a separate future-scope
review. Final sealed Daybreak scan evidence remains **PENDING** and applies only
to its recorded revision, configuration and environment; scanner availability is
not a result. Independent human threat-model validation remains
an explicit #399 closure gate. Automated security review,
CodeQL, Snyk, and hosted conformance evidence do not substitute for independent
human threat-model validation. The user will perform that independent review
personally against the final integrated revision; it is an issue-closure gate,
not a blocker for already authorized implementation merges. Deployment operators own the live-host and
bridge/OAuth boundary, prompt/content handling, and quiescence attestation;
their dispositions are to keep unsupported remote bridges out of the assessed
local-stdio scope, treat peer content as untrusted, and stop all same-user
writers before migration or reconciliation. These deployment controls remain
explicit residuals rather than delivered local-runtime claims. Issue #399 remains
open until the exact correction and documentation evidence is recorded and the
user records the independent human threat-model reviewer, date, accepted
revision, and disposition of any findings.
The closure packet must also pin the correction PR/reviewed head/merge,
documentation PR/merge, final combined-main SHA, local wheel/bundle and focused
regressions, hosted and security run identifiers, review-thread disposition,
the 76-row/B1–B9 validation, and the residual worksheet in the threat model.

For each reviewed row add exact paths, reviewed SHA, reviewer identity/date,
checks/evidence, findings, disposition, residual risk acceptance/expiry and next
review trigger. Record third-party provenance and review separately. Changed
behavior invalidates prior scope approval. Follow the
[engineering review policy](../ENGINEERING_REVIEW.md). No automated result or
threat-model entry closes this human-review backlog.

## Squad tooling inventory

`.squad/**`, generated client agents/MCP configuration and automatic orchestration
instructions introduce third-party Squad 2.0.0 contributor tooling. Provenance is
`github/squad` / `@bradygaster/squad-cli@2.0.0`; local policy adaptations are described
in `docs/SQUAD.md`. Independent human supply-chain and permission review is pending
under R-CI, owned by the maintainer before enabling optional hosted workflows or
expanding tooling permissions. No automated check closes this review obligation.
