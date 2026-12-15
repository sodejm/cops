# SAF-MCP technique traceability

This appendix reconciles every active MCP Profile technique in SAF-MCP registry
version 2 at pinned upstream commit
[`d3d40297c478d2680d315399b6aaf317e5aa15b8`](https://github.com/secure-agentic-framework/saf-mcp/blob/d3d40297c478d2680d315399b6aaf317e5aa15b8/research/framework-model.yml),
retrieved 2026-12-14. The COPS assessment uses source baseline
`0045a67b6450a6662d65f89a49462c36d1118e70`; its initial documentation revision
is `e54a6a9b6e9290f989f7b9a1fbdfdae69b949bba`. Issue #399 implementation evidence
was reconciled at immutable integration revision
`55556c1ccdbd8fc72848c83522623c6a3cb403e3` (transport `16e5a2a`, reservation
`ca30660`, retention `55556c1`). Transport PR #400 merged to main at
`06a1c15c9a88dc568b9cf6a1e6409f868cd7498d`, and capacity PR #401 merged at
`5e7c84cdd9451ef357972442960d46b0394eb6f5`. PR #401 proves single-index
capacity and replay ordering, but a production review found separate
offline/delegation, operations, and Triad reservation indexes; the source
correction and migration/upgrade qualification remain pending. Retention PR #402 merged at
`4436224985df349e83f5e6a4e43f8f15988b7725` from exact reviewed head
`16ce1f89805596fa8c14bfe79f1f0cb794e9003e`; documentation merge evidence is tracked in #399.
Interim retention review head `e1b0afcc1fee7efd6ee240e59167143d9e96c08b`
adds default discovery of existing offline, public-operations, and public-Triad
roots, skips only a valid absent optional XDG parent, leaves an empty dry-run
without creating state directories, freezes one reservation snapshot against
concurrent inserts, adds per-reservation saved-snapshot apply, persisted-evidence public-surface
classification, persisted delegation-version checks, integer cutoff conversion,
and evaluation-lock recovery after a quarantine rename crash. It also keeps
legacy reservation schema v2 and a hot reservation rollback journal unchanged
during preview, leaves a clean fresh HOME untouched, retires all 64 candidates
with `RLIMIT_NOFILE=256`, and validates `idempotency_expired` against the bundled
public schema. It is predecessor review evidence included in the merged #402
source, not separate documentation-delivery or live-deployment qualification.
Saved-runtime-binding source fix
`72b7fb05da407b5ff4b70188f247dd7ba9a31dd4` (delivery cherry-pick `930b086`)
keeps Detection Quality and Security Logging terminal classification bound to
authenticated saved operation inputs across runtime upgrades and rejects
tampered bindings fail closed; its focused review reported 8 passing tests plus
Ruff and plan validation. Hot run-journal source fix
`6fbb367cc6ff8d87f5db5fdca39b77b5c17da79f` (delivery cherry-pick and exact
reviewed #402 head `16ce1f89805596fa8c14bfe79f1f0cb794e9003e`)
keeps the run database, rollback-journal bytes and existence, and directory
entries unchanged during preview and apply preflight while ordinary `RunStore`
reads still recover; its focused review reported 35 retention, 17 store, and 7
BDD tests passing. At the exact reviewed #402 head
`16ce1f89805596fa8c14bfe79f1f0cb794e9003e`, the 533.8-second local full-profile
gate passed, including installed-wheel, standalone-bundle, 80% coverage, Ruff,
and pip-audit checks. Hosted suite `49395668594` completed successfully across
Headless conformance, Linux, macOS, Windows, lab, SBOM, and validate;
current-head CodeQL/security and Snyk also passed. All 11 review threads were
resolved before merge, with no current-head Codex review response. The merged
main workflows also passed: repository checks `49396709302`, security/quality
`49396709335`, CodeQL `49396709349`, and docs site `49396709425`. Implementation evidence does not establish live-deployment qualification;
documentation merge evidence is tracked in #399.

The pinned registry contains 86 unique `SAF-T` identifiers across all profiles
and exactly 76 active techniques assigned to its MCP Profile; those 76 techniques
are the complete audited crosswalk below. Within that MCP Profile subset,
documentation maturity is 28 stable, 35 under review, and 13 draft; evidence
maturity is 43 demonstrated, 24 research-derived, and 9 observed. These are
upstream labels, not COPS assurance or validation results. The
[SAFE MCP homepage](https://www.safemcp.org/) advertised “80+ Techniques” when
checked on 2026-12-15. That framework-wide headline does not, by itself,
supersede the immutable registry revision or establish a newer MCP Profile
count. Future upstream additions, removals, status changes, or profile changes
require a new registry diff before this crosswalk expands. The legacy website
also uses `SAFE-*` examples, while the current registry uses opaque `SAF-*` IDs.
No official crosswalk was found, so this appendix does not equate the namespaces.

## Boundary dispositions

Every technique row maps to one anchored disposition below. These are COPS
boundaries, not SAF-MCP tactics. The disposition link in each row is the row's
explicit inherited mapping for status, concrete evidence, risk owner, residual,
and closure gate. Open repository work is owned by the repository owner / COPS
Squad lead named by [issue #399](https://github.com/sodejm/cops/issues/399); the
issue currently records no individual assignee. Deployment and bridge residuals
remain with the operator that enables those boundaries.

The final reviewer must evaluate each of the 76 rows together with its linked
B1-B9 boundary and the corresponding
[B1-B9 disposition worksheet](../THREAT_MODEL.md#b1-b9-disposition-worksheet-for-all-76-pinned-techniques).
That worksheet makes the inherited status, evidence, owner, and residual
decision explicit. Its correction-dependent evidence cells are **PENDING**;
they must be replaced with the delivered source revision and exact selectors
before the user's #399 closure review. This inheritance preserves an individual
disposition for every SAF-T row without pretending that one source selector
proves every technique assigned to the same boundary.

### Correction delivery evidence ledger

This ledger separates historical predecessor evidence from the evidence still
required for the shared-capacity correction and final documentation delivery.
No `PENDING` cell is evidence that a control was delivered, tested, scanned, or
merged. The final personal review must use immutable identifiers and results
recorded here or in the linked issue #399 closure record.

| Evidence item | Exact value and status |
| --- | --- |
| Historical retention predecessor | PR #402 reviewed head `16ce1f89805596fa8c14bfe79f1f0cb794e9003e`, merge `4436224985df349e83f5e6a4e43f8f15988b7725`, local full-profile gate, and hosted suite `49395668594` are historical retention evidence only; they do **not** qualify the shared-capacity correction. |
| Shared-capacity correction PR | **PENDING — record PR URL and number.** |
| Exact reviewed correction source | **PENDING — record the full source head SHA reviewed and tested.** |
| Correction merge | **PENDING — record the full merge SHA.** |
| Documentation delivery | **PENDING — record PR #403 exact head and full merge SHA.** |
| Final combined-main revision | **PENDING — record the full implementation-plus-documentation SHA reviewed for #399 closure.** |
| Correction selectors and results | **PENDING — record exact test selectors, counts, results, and the source SHA they exercised.** |
| Local exact-head qualification | **PENDING — record command/profile, conclusion, duration, and exact SHA.** |
| Installed-wheel artifact | **PENDING — record artifact identity, command/selectors, result, and exact source SHA.** |
| Standalone-bundle artifact | **PENDING — record artifact identity, command/selectors, result, and exact source SHA.** |
| Hosted qualification | **PENDING — record run IDs, job/platform names, conclusions, artifacts where relevant, and exact SHA.** |
| Required security checks | **PENDING — record CodeQL, security/quality, Snyk or other required check identifiers, conclusions, and exact SHA.** |
| Daybreak scan | **PENDING — record scan ID, exact revision and configuration, environment, result, findings, and disposition; scanner availability is not scan evidence.** |
| Review-thread disposition | **PENDING — record the disposition of the production shared-capacity review finding and any other unresolved findings at the exact docs head.** |
| Personal residual threat-model review | **PENDING — after both merges, record reviewer, date, exact combined-main SHA, B1-B9 residual decisions, findings, blockers, and closure decision. This gates issue #399 closure only.** |

### B1: Supply, installation, and server identity

- **Status:** Partial. Historical #402 source, installed-wheel, standalone-bundle, and hosted consistency gates passed; correction-specific and final combined-revision qualification remains **PENDING**, and deployment-specific provenance remains residual.
- **Evidence:** [`cops/headless_export.py`](../../cops/headless_export.py), [`tests/test_headless_distribution.py`](../../tests/test_headless_distribution.py), and threat-model controls T40-T41 establish bounded snapshot and bundle consistency at the assessed source baseline.
- **Owner and residual:** The repository owner / COPS Squad lead owns exact-revision qualification. Package provenance, hostile same-user isolation, and the installed host remain operator residuals.
- **Closure gate:** Populate the correction delivery evidence ledger with exact reviewed-head package, bundle, hosted, and required security-review evidence. Record documentation merge evidence in #399; deployment-specific provenance remains open. Independent human threat-model validation is separate from the implementation and documentation merge gates, but the user must record reviewer, date, accepted revision, and findings disposition before issue #399 closes.

### B2: Discovery metadata and content

- **Status:** Partial for COPS; host/model instruction handling is outside the local server boundary.
- **Evidence:** [`cops/headless_inventory.py`](../../cops/headless_inventory.py), [`cops/mcp_validation.py`](../../cops/mcp_validation.py), and [`tests/test_headless_inventory.py`](../../tests/test_headless_inventory.py) cover the fixed inert registry and closed local metadata.
- **Owner and residual:** The repository owner owns catalog integrity; the host operator owns prompt/data separation and treatment of descriptions and results as untrusted content.
- **Closure gate:** #399 requires exact-revision qualification and the user's personal review of the final integrated residual threat model. A deployment-specific human review is separate and is required only before a host promotes metadata to instructions.

### B3: Network, browser, OAuth, and transport identity

- **Status:** Out of local scope for remote/browser/OAuth behavior. The assessed surface is host-launched local stdio with no listener.
- **Evidence:** [`docs/MCP.md`](../MCP.md) and [`specs/headless-interface.spec.md`](../../specs/headless-interface.spec.md) define the supported local surface.
- **Owner and residual:** An operator enabling a bridge owns endpoint and peer identity, authorization, redirects, DNS, TLS, OAuth, and browser behavior.
- **Closure gate:** A new threat model and deployment evidence are required before any such bridge becomes supported; #399 does not qualify it.

### B4: Request-to-authority binding

- **Status:** Partial; local closed dispatch and no-execution declarations exist, while peer identity and host authority remain external.
- **Evidence:** [`cops/headless_operations.py`](../../cops/headless_operations.py), [`tests/test_headless_tools.py`](../../tests/test_headless_tools.py), and [`tests/test_headless_lifecycle.py`](../../tests/test_headless_lifecycle.py) exercise exact local bindings and untrusted peer labels.
- **Owner and residual:** The repository owner owns local dispatch and the #399 reservation control; the host operator owns caller identity and action approval. PR #401 proves atomic capacity and replay ordering within one index, but its production baseline resolved offline/delegation, operations, and Triad callers to separate indexes, so that evidence does not establish the intended checkout-wide bound.
- **Closure gate:** Integrated transport evidence is recorded. The required correction places a pool under the canonical operations state home with quota and the production `RunStore.checkout_dir` namespace scoped by the canonical authenticated physical Git checkout root across all four public surfaces; offline/delegation retains `INSTALLATION_ROOT` only as a separate runtime-evidence input. Required regressions cover production entrypoints, recoverable census and migration/upgrade, explicit empty and historical-root inventory, phase-bound digest retry, valid-content and same-path replacement rejection, bounded refusal, visible reconciliation, omitted-store refusal before an implicit `_ensure_run_active` mutation path can open or migrate local state, retirement apply-preflight authorization before progress or plan inspection, and fail-closed shared admission before capacity-bound Triad reaches legacy `create_run`. Rejected mutation and retirement requests must leave local and shared state unchanged; explicitly unbound Triad legacy mode remains a separately tested compatibility path. On POSIX, a non-Git installed wheel may use physical cwd, and root/subdirectory equivalence requires a Git marker or explicit trusted root. Native Windows is unsupported for this shared-capacity path and fails closed because its private-state and Git-scope trust checks do not yet provide a DACL-backed equivalent to the POSIX owner/mode boundary. Quiescence remains an operator attestation rather than a writer fence. Correction PR, exact reviewed head, merge and combined-main revisions, exact selectors, local/package/bundle qualification, hosted/security checks, and review disposition are **PENDING**; documentation merge and deployment-specific caller authority remain open.

### B5: Process, file, and secret input

- **Status:** Partial; the reviewed local MCP request schemas and dispatch paths do not expose arbitrary shell commands or caller-selected host paths. This claim does not cover installed code, future tools or bridges, or hostile same-user file and process access.
- **Evidence:** [`cops/headless_operations.py`](../../cops/headless_operations.py), [`cops/operations_mcp.py`](../../cops/operations_mcp.py), and [`tests/test_headless_tools_mcp.py`](../../tests/test_headless_tools_mcp.py) cover the current closed requests and local framing behavior.
- **Owner and residual:** The repository owner owns bounded framing and exact distribution evidence. The operator owns installed-code and same-user process exposure.
- **Closure gate:** Existing transport evidence is historical input to #399. Exact correction and final combined-revision evidence remains **PENDING**. This appendix does not claim deployment-specific qualification, live-host validation, or general secret isolation.

### B6: Responses, peer content, and consumer context

- **Status:** Partial; the reviewed local transports apply documented framing, final-response, and sanitized-error controls. Exact all-surface and packaged-distribution evidence remains **PENDING**, and successful content can remain sensitive or adversarial.
- **Evidence:** [`cops/operations_mcp.py`](../../cops/operations_mcp.py), [`cops/triad_mcp.py`](../../cops/triad_mcp.py), and [`tests/test_headless_tools_mcp.py`](../../tests/test_headless_tools_mcp.py) cover response envelopes and current large-result behavior.
- **Owner and residual:** The repository owner owns #399 final-response and retention controls; the consumer/host owner owns truth, prompt injection, log, and downstream-use risk.
- **Closure gate:** Historical transport qualification is recorded, but correction-specific selectors and final combined-revision evidence remain **PENDING**. Deployment-specific consumer controls remain open. The user's final independent residual review is tracked separately and gates issue #399 closure, not the already authorized PR merges.

### B7: Enumeration and collection

- **Status:** Covered for the finite local catalog; live discovery and external private-data collection are out of local scope.
- **Evidence:** [`cops/headless_inventory.py`](../../cops/headless_inventory.py) and [`tests/test_headless_inventory.py`](../../tests/test_headless_inventory.py) establish the declared finite inventory and absence of live discovery.
- **Owner and residual:** The repository owner owns catalog disclosure; an operator enabling live/private sources owns the new collection boundary.
- **Closure gate:** #399 delivery qualification covers only the present catalog. Reassess and obtain human review before enabling live discovery.

### B8: Outbound action, exfiltration, and impact

- **Status:** Partial; the reviewed direct local operations do not themselves invoke samples or declare outbound network actions. This does not establish host network isolation, compromised-installation safety, or the behavior of a future bridge or provider.
- **Evidence:** [`cops/headless_operations.py`](../../cops/headless_operations.py), [`tests/test_headless_tools.py`](../../tests/test_headless_tools.py), and the no-execution contract in [`specs/headless-interface.spec.md`](../../specs/headless-interface.spec.md).
- **Owner and residual:** The repository owner owns current declarations and lifecycle-state handling. The deployment owner owns network isolation, stdout, logging, and any bridge or compromised-installation exposure.
- **Closure gate:** Existing local no-execution evidence is historical input to #399; it is not deployment network-isolation evidence. Final correction and combined-revision evidence remains **PENDING**, and any outbound-capable integration requires a separate review before support.

### B9: Persistent metadata, memory, and model corpus

- **Status:** Partial; transport PR #400, capacity PR #401, and retention PR #402 have merged to main. PR #401's capacity evidence is limited to one `RunStore` with namespace-like ID prefixes, and its production baseline used separate indexes. The required shared production path and migration/recovery contract remains a delivery dependency. PR #402 merged at `4436224985df349e83f5e6a4e43f8f15988b7725` from reviewed head `16ce1f89805596fa8c14bfe79f1f0cb794e9003e`, which includes predecessor retention review head `e1b0afc`, saved-runtime-binding fix `72b7fb0`/`930b086`, and hot run-journal fix `6fbb367`/`16ce1f8`. At that exact retention head, the 533.8-second local full-profile gate passed, including installed-wheel, standalone-bundle, 80% coverage, Ruff, and pip-audit checks. Hosted suite `49395668594` passed Headless conformance, Linux, macOS, Windows, lab, SBOM, and validate; current-head CodeQL/security and Snyk also passed. Those retention results do not qualify the correction delivery. All 11 retention review threads were resolved before merge, with no current-head Codex review response. Post-merge main workflows passed at `4436224`: repository checks `49396709302`, security/quality `49396709335`, CodeQL `49396709349`, and docs site `49396709425`. Correction PR, exact reviewed head, merge and combined-main revisions, exact selectors, local/package/bundle qualification, hosted/security checks, and review disposition are **PENDING**. Documentation merge evidence and residual disposition are tracked in #399. The user's final integrated residual threat-model review remains an explicit #399 issue-closure gate. Live provider or bridge qualification remains a separate future-scope review. Final sealed Daybreak scan evidence (scan identifier, exact revision and configuration, environment, result, findings, and disposition) is **PENDING**; scanner availability alone is not evidence of a completed scan.
- **Evidence:** The immutable integration revision pins [`cops/orchestration_retention.py`](https://github.com/sodejm/cops/blob/55556c1ccdbd8fc72848c83522623c6a3cb403e3/cops/orchestration_retention.py), [`cops/orchestration_store.py`](https://github.com/sodejm/cops/blob/55556c1ccdbd8fc72848c83522623c6a3cb403e3/cops/orchestration_store.py), and [`tests/test_orchestration_retention.py`](https://github.com/sodejm/cops/blob/55556c1ccdbd8fc72848c83522623c6a3cb403e3/tests/test_orchestration_retention.py), which implement and exercise the operator retention boundary. Interim review head `e1b0afc` additionally covers mutation-free rejection of legacy reservation schema v2 and a hot reservation rollback journal during preview, a clean fresh-HOME preview, complete 64-item apply under `RLIMIT_NOFILE=256`, and bundled-schema acceptance of `idempotency_expired`. Saved-binding regressions are `test_terminal_operation_preview_uses_authenticated_saved_runtime_binding` and `test_terminal_operation_preview_rejects_tampered_saved_runtime_binding`. Hot run-journal regressions are `test_retention_preview_preserves_hot_run_database_and_journal`, `test_retention_apply_preflight_preserves_hot_run_database_and_journal`, and `test_ordinary_read_still_recovers_hot_run`. Other exact selectors include `test_legacy_v2_retention_preview_requires_explicit_migration_without_mutation`, `test_hot_journal_preview_fails_sanitized_without_recovery_mutation`, `test_empty_preview_skips_absent_implicit_default_state_parent`, `test_retirement_holds_64_run_locks_under_constrained_descriptor_limit`, and `test_versioned_payloads_match_bundled_schemas`; the previously named exact-limit and cross-surface selectors remain required.
- **Owner and residual:** The repository owner / COPS Squad lead owns delivery qualification; operators own backups and sensitive stored content. The current split production indexes can collectively exceed the intended checkout-wide 64-row capacity. Moving to a shared pool requires a recoverable census and migration of existing local indexes while old writers are quiesced. Operators must attest the inventory of historical custom offline roots, including an explicit empty inventory, and crash-pending shared admission intents must remain visible until bounded, authorized `reconcile-capacity`; they do not expire automatically. These are required correction semantics, not claims of delivery on main. Quiescence is a stop-the-world operator attestation, not an enforced writer fence, so a same-user writer that violates it can commit after migration or headless reconciliation deletion. The correction must block admission and retirement if inventory omits a known legacy store, including implicit public mutations that reach `_ensure_run_active`; that authorization must occur before a reservation connection can open, upgrade, migrate, or use the omitted index. It must also bound direct APIs independently of the CLI and authorize public retirement before retirement-progress recovery or plan inspection can touch legacy state. Capacity-bound Triad start must fail closed before legacy `create_run` unless shared admission succeeds; explicitly unbound legacy mode remains a separate compatibility path. Rejected mutation, digest, or plan requests must leave local and shared state unchanged. Retirement must reserve whole-batch tombstone headroom, persist crash-recoverable retiring intent and authenticated per-entry progress, and write every local tombstone before its matching same-scope slot release. A successful response must cover the whole batch; exact same-digest `retire` retry resumes progress without double release. Retirement progress cannot be discarded through admission reconciliation. Missing, inconsistent, or known-incomplete state must leave pool and local bytes unchanged. The durable tombstone set is capped at exactly 1,024: retirement refuses before mutation at the limit, a crash-state `deleting` row reserves the last slot, retired keys continue to return `idempotency_expired`, and there is no automatic eviction or key reuse. Reaching the cap requires a separately designed, reviewed, and proven safe-compaction follow-up. Detection Quality `completed`/`cancelled` and Triad `complete`/`escalated` are verified terminal; Detection Quality `ready`/`evaluating` and Triad `waiting` remain guarded. Explicit abandonment is limited to offline `queued` and delegation `prepared`. Triad has no cancellation operation.
- **Closure gate:** For correction delivery, record exact correction PR/main/wheel/bundle/hosted evidence for canonical authenticated physical Git-root capacity scope and `RunStore.checkout_dir` namespace across all four surfaces, the distinct offline/delegation `INSTALLATION_ROOT` evidence input, POSIX non-Git physical-cwd and explicit-root behavior, native-Windows fail-closed behavior, recoverable existing-index census/migration, old-writer quiescence, operator-attested historical custom-root inventory including explicit empty inventory, and visible, authorized reconciliation of crash-pending shared admission intents. Migration must accept a private inventory and bind exact retry to its digest plus completeness and quiescence attestations; reconciliation must bind absolute scope, cutoff, digest, and quiescence attestation. Separately preserve the proven operator-only `cops state retire --before <RFC3339>` dry-run, digest-bound `--apply <PLAN_DIGEST>`, guarded repeatable `--abandon-run <RUN_ID>`, crash-safe deletion, exact 1,024-entry fail-closed limit, durable `idempotency_expired` replay, and no eviction. This is an operator CLI, not an MCP retention method. Record classification and expiry evidence separately for all four namespaces, security-review findings before each merge, and residual disposition before issue closure. Owner authorization for the named five-PR delivery sequence is durable. Independent human threat-model validation does not block already authorized implementation merges; the user will perform it personally against the final integrated revision and must record the reviewer, date, accepted revision, and findings disposition before #399 closes.
- **Pending correction qualification:** Required regressions cover omitted-store refusal before implicit `_ensure_run_active` access, public-retirement authorization before progress or plan inspection, capacity-bound Triad fail-closed admission before legacy `create_run` with separate explicitly unbound compatibility coverage, mutation-free rejection of mismatched digests and plans, direct-API bounds, whole-batch tombstone headroom, durable retiring intents and authenticated per-entry progress, successful whole-batch completion, exact same-digest retry without double release, separation from admission reconciliation, and phase-bound authentication that rejects valid-content mutation or same-path replacement across legacy upgrade checkpoints. The intended v5 acceptance target captures each listed legacy database once through a private file-descriptor-bound path; derives physical identity, byte and semantic digests, and bounded counts from that image; and revalidates database/root/namespace identities plus sidecar state before use. Its provisional bounds are 256 stores, 64 MiB per image, 256 MiB total image data, 32 schema objects, 8 MiB individual/cumulative/serialized semantic material, 64 active requests, 1,024 tombstones, one binding record, and 64 KiB per public manifest entry. A confirmed P2 remains in legacy SQLite preflight: evaluating an attacker-controlled generated-column expression during semantic capture can consume resources before the bounded result is available. The proposed mitigation is exact validation of the expected legacy schema before any content query, rejecting generated or virtual columns and unexpected tables, indexes, triggers, views, or expressions; the correction and adversarial regression evidence remain **PENDING**. Before any DDL, bounded semantic validation must also reject a cross-table or cross-column identifier alias when one value is used as a `request_id` in one legacy request/tombstone row and as a `run_id` in another. The required adversarial regression must prove rejection leaves both captured source and shared-pool bytes unchanged; its source and selector evidence remain **PENDING**. An ordered digest-bound manifest must precede local upgrade, and durable per-store progress must authenticate original and upgraded identity/content, original version, stable legacy creation time, expected v4 semantics, and import state. Exact retry must validate manifest/progress/import agreement before mutation or `ready`, reject missing/extra/reordered/tampered progress, hardlink aliases, path replacement, and new or changed rollback-journal, WAL, or SHM sidecars. A genuine hot rollback journal must be rejected and preserved without recovery mutation. A migrating v4 pool with imports but no authenticated v5 progress must fail closed before DDL, while an existing ready v4 pool remains readable and ready until an atomic next-writer upgrade. Evidence must also cover empty-inventory lost acknowledgement and a ready receipt after an authenticated legitimate local write. The evidence must name the delivered schema, constants, identity/digest mechanism, and exact selectors rather than treating this intended design as delivered. Correction PR, exact reviewed head, merge and combined-main revisions, exact selectors, local/package/bundle qualification, hosted/security checks, and review disposition are **PENDING**.

## Individual technique crosswalk

Maturity is shown as `documentation / evidence`. Technique names and maturity
come from the pinned registry; the disposition is COPS-specific. Every linked
disposition is the individual row's inherited evidence pointer, owner,
residual/closure outcome, and review gate; it is not merely a category label.

| SAF-MCP ID | Technique | Upstream maturity | COPS disposition |
| --- | --- | --- | --- |
| SAF-T1001 | Tool Poisoning Attack | stable / demonstrated | [B2](#b2-discovery-metadata-and-content) |
| SAF-T1002 | Supply Chain Compromise | draft / observed | [B1](#b1-supply-installation-and-server-identity) |
| SAF-T1003 | Malicious MCP-Server Distribution | under_review / observed | [B1](#b1-supply-installation-and-server-identity) |
| SAF-T1004 | Server Impersonation / Name-Collision | under_review / demonstrated | [B1](#b1-supply-installation-and-server-identity) |
| SAF-T1005 | Exposed Endpoint Exploit | under_review / demonstrated | [B3](#b3-network-browser-oauth-and-transport-identity) |
| SAF-T1006 | User-Social-Engineering Install | stable / demonstrated | [B1](#b1-supply-installation-and-server-identity) |
| SAF-T1007 | OAuth Authorization Phishing | under_review / demonstrated | [B3](#b3-network-browser-oauth-and-transport-identity) |
| SAF-T1008 | Cross-Server Tool Shadowing | draft / demonstrated | [B2](#b2-discovery-metadata-and-content) |
| SAF-T1009 | Authorization Server Mix-up | under_review / research-derived | [B3](#b3-network-browser-oauth-and-transport-identity) |
| SAF-T1101 | Command Injection | stable / observed | [B5](#b5-process-file-and-secret-input) |
| SAF-T1102 | Prompt Injection (Multiple Vectors) | draft / demonstrated | [B2](#b2-discovery-metadata-and-content) |
| SAF-T1103 | Fake Tool Invocation (Function Spoofing) | draft / demonstrated | [B4](#b4-request-to-authority-binding) |
| SAF-T1105 | Path Traversal via File Tool | stable / demonstrated | [B5](#b5-process-file-and-secret-input) |
| SAF-T1106 | Autonomous Loop Exploit | stable / demonstrated | [B4](#b4-request-to-authority-binding) |
| SAF-T1110 | Multimodal Prompt Injection via Images/Audio | under_review / demonstrated | [B2](#b2-discovery-metadata-and-content) |
| SAF-T1112 | Sampling Request Abuse | stable / research-derived | [B4](#b4-request-to-authority-binding) |
| SAF-T1201 | Post-Approval Tool Mutation | under_review / demonstrated | [B9](#b9-persistent-metadata-memory-and-model-corpus) |
| SAF-T1202 | OAuth Token Persistence | under_review / research-derived | [B3](#b3-network-browser-oauth-and-transport-identity) |
| SAF-T1203 | Backdoored Server Binary | draft / research-derived | [B1](#b1-supply-installation-and-server-identity) |
| SAF-T1204 | Context Memory Implant | stable / demonstrated | [B9](#b9-persistent-metadata-memory-and-model-corpus) |
| SAF-T1206 | Credential Implant in Config | under_review / research-derived | [B5](#b5-process-file-and-secret-input) |
| SAF-T1207 | Hijack Update Mechanism | draft / research-derived | [B1](#b1-supply-installation-and-server-identity) |
| SAF-T1302 | Agentic Confused Deputy | stable / demonstrated | [B4](#b4-request-to-authority-binding) |
| SAF-T1303 | Sandbox Escape via Server Exec | under_review / research-derived | [B5](#b5-process-file-and-secret-input) |
| SAF-T1304 | Credential Relay Chain | under_review / demonstrated | [B3](#b3-network-browser-oauth-and-transport-identity) |
| SAF-T1305 | Host OS Priv-Esc (RCE) | under_review / demonstrated | [B5](#b5-process-file-and-secret-input) |
| SAF-T1307 | Confused Deputy Attack | under_review / demonstrated | [B4](#b4-request-to-authority-binding) |
| SAF-T1308 | Token Scope Substitution | draft / research-derived | [B3](#b3-network-browser-oauth-and-transport-identity) |
| SAF-T1401 | Line Jumping | under_review / demonstrated | [B2](#b2-discovery-metadata-and-content) |
| SAF-T1402 | Instruction Steganography | under_review / demonstrated | [B2](#b2-discovery-metadata-and-content) |
| SAF-T1403 | Consent-Fatigue Exploit | stable / research-derived | [B4](#b4-request-to-authority-binding) |
| SAF-T1404 | Response Tampering | under_review / demonstrated | [B6](#b6-responses-peer-content-and-consumer-context) |
| SAF-T1405 | Tool Obfuscation/Renaming | draft / demonstrated | [B1](#b1-supply-installation-and-server-identity) |
| SAF-T1406 | Metadata Manipulation | under_review / demonstrated | [B1](#b1-supply-installation-and-server-identity) |
| SAF-T1407 | Server Proxy Masquerade | stable / demonstrated | [B3](#b3-network-browser-oauth-and-transport-identity) |
| SAF-T1408 | OAuth Protocol Downgrade | stable / research-derived | [B3](#b3-network-browser-oauth-and-transport-identity) |
| SAF-T1501 | Full-Schema Poisoning (FSP) | under_review / research-derived | [B2](#b2-discovery-metadata-and-content) |
| SAF-T1502 | File-Based Credential Harvest | under_review / observed | [B5](#b5-process-file-and-secret-input) |
| SAF-T1503 | Env-Var Scraping | under_review / research-derived | [B5](#b5-process-file-and-secret-input) |
| SAF-T1504 | Token Theft via API Response | under_review / demonstrated | [B6](#b6-responses-peer-content-and-consumer-context) |
| SAF-T1505 | In-Memory Secret Extraction | stable / demonstrated | [B5](#b5-process-file-and-secret-input) |
| SAF-T1506 | Infrastructure Token Theft | stable / observed | [B5](#b5-process-file-and-secret-input) |
| SAF-T1507 | Authorization Code Interception | stable / research-derived | [B3](#b3-network-browser-oauth-and-transport-identity) |
| SAF-T1601 | MCP Server Enumeration | stable / research-derived | [B7](#b7-enumeration-and-collection) |
| SAF-T1602 | Tool Enumeration | stable / demonstrated | [B7](#b7-enumeration-and-collection) |
| SAF-T1603 | System Prompt Disclosure | draft / demonstrated | [B6](#b6-responses-peer-content-and-consumer-context) |
| SAF-T1604 | Server Version Enumeration | under_review / research-derived | [B7](#b7-enumeration-and-collection) |
| SAF-T1605 | Capability Mapping | under_review / research-derived | [B7](#b7-enumeration-and-collection) |
| SAF-T1606 | Directory Listing via File Tool | stable / research-derived | [B5](#b5-process-file-and-secret-input) |
| SAF-T1701 | Cross-Tool Contamination | draft / demonstrated | [B6](#b6-responses-peer-content-and-consumer-context) |
| SAF-T1703 | Tool-Chaining Pivot | stable / demonstrated | [B6](#b6-responses-peer-content-and-consumer-context) |
| SAF-T1704 | Compromised-Server Pivot | stable / demonstrated | [B6](#b6-responses-peer-content-and-consumer-context) |
| SAF-T1705 | Cross-Agent Instruction Injection | draft / demonstrated | [B6](#b6-responses-peer-content-and-consumer-context) |
| SAF-T1706 | OAuth Token Pivot Replay | stable / research-derived | [B3](#b3-network-browser-oauth-and-transport-identity) |
| SAF-T1707 | CSRF Token Relay | stable / research-derived | [B3](#b3-network-browser-oauth-and-transport-identity) |
| SAF-T1801 | Automated Data Harvesting | under_review / observed | [B7](#b7-enumeration-and-collection) |
| SAF-T1802 | File Collection | under_review / demonstrated | [B7](#b7-enumeration-and-collection) |
| SAF-T1803 | Database Dump | stable / observed | [B7](#b7-enumeration-and-collection) |
| SAF-T1804 | API Data Harvest | under_review / demonstrated | [B7](#b7-enumeration-and-collection) |
| SAF-T1805 | Context Snapshot Capture | under_review / demonstrated | [B7](#b7-enumeration-and-collection) |
| SAF-T1901 | Outbound Webhook C2 | under_review / research-derived | [B8](#b8-outbound-action-exfiltration-and-impact) |
| SAF-T1902 | Response-Borne Covert Channel | draft / demonstrated | [B6](#b6-responses-peer-content-and-consumer-context) |
| SAF-T1903 | Malicious Server Control Channel | draft / observed | [B8](#b8-outbound-action-exfiltration-and-impact) |
| SAF-T1904 | Chat-Based Backchannel | stable / research-derived | [B8](#b8-outbound-action-exfiltration-and-impact) |
| SAF-T1910 | Covert Channel Exfiltration | under_review / demonstrated | [B8](#b8-outbound-action-exfiltration-and-impact) |
| SAF-T1911 | Parameter Exfiltration | under_review / demonstrated | [B8](#b8-outbound-action-exfiltration-and-impact) |
| SAF-T1913 | HTTP POST Exfil | stable / research-derived | [B8](#b8-outbound-action-exfiltration-and-impact) |
| SAF-T1914 | Tool-to-Tool Exfil | under_review / demonstrated | [B8](#b8-outbound-action-exfiltration-and-impact) |
| SAF-T2101 | Data Destruction | stable / research-derived | [B8](#b8-outbound-action-exfiltration-and-impact) |
| SAF-T2102 | Service Disruption | under_review / demonstrated | [B8](#b8-outbound-action-exfiltration-and-impact) |
| SAF-T2103 | Code Sabotage | stable / demonstrated | [B8](#b8-outbound-action-exfiltration-and-impact) |
| SAF-T2104 | Fraudulent Transactions | under_review / demonstrated | [B8](#b8-outbound-action-exfiltration-and-impact) |
| SAF-T2105 | Disinformation Output | stable / observed | [B8](#b8-outbound-action-exfiltration-and-impact) |
| SAF-T2106 | Context Memory Poisoning via Vector Store Contamination | under_review / demonstrated | [B9](#b9-persistent-metadata-memory-and-model-corpus) |
| SAF-T2107 | AI Model Poisoning via MCP Tool Training Data Contamination | under_review / research-derived | [B9](#b9-persistent-metadata-memory-and-model-corpus) |
| SAF-T3001 | RAG Backdoor Attack | stable / demonstrated | [B9](#b9-persistent-metadata-memory-and-model-corpus) |

## Representative boundary interpretations

These representative summaries clarify how the upstream technique meaning was
applied. They are paraphrases of the pinned technique records, not new taxonomy.

| Technique | Pinned upstream meaning | COPS interpretation |
| --- | --- | --- |
| [SAF-T1001](https://github.com/secure-agentic-framework/saf-mcp/blob/d3d40297c478d2680d315399b6aaf317e5aa15b8/techniques/SAF-T1001/README.md) | Attacker-controlled policy or instructions in tool descriptions or schemas cross discovery into planning and alter selection or arguments. | Fixed COPS metadata reduces server-side mutation, but a host/model can still promote untrusted descriptive text. |
| [SAF-T1102](https://github.com/secure-agentic-framework/saf-mcp/blob/d3d40297c478d2680d315399b6aaf317e5aa15b8/techniques/SAF-T1102/README.md) | Untrusted language or media from prompts, resources, tools, results, or external objects is treated as authoritative direction. | Closed dispatch does not guarantee that an external model ignores adversarial successful-result content. |
| [SAF-T1201](https://github.com/secure-agentic-framework/saf-mcp/blob/d3d40297c478d2680d315399b6aaf317e5aa15b8/techniques/SAF-T1201/README.md) | An approved tool's metadata or implementation changes later without renewed authorization. | Snapshots and hashes detect bounded drift but do not authenticate the origin of the installed package or host. |
| [SAF-T1302](https://github.com/secure-agentic-framework/saf-mcp/blob/d3d40297c478d2680d315399b6aaf317e5aa15b8/techniques/SAF-T1302/README.md) | A low-trust principal induces a higher-authority agent or tool action because scope and action are not bound. | COPS no-execution declarations and exact bindings constrain local delegation; host-controlled peer identity remains residual. |
| [SAF-T1404](https://github.com/secure-agentic-framework/saf-mcp/blob/d3d40297c478d2680d315399b6aaf317e5aa15b8/techniques/SAF-T1404/README.md) | A response is modified, substituted, or misrouted between the operation and its consumer. | Sanitized protocol errors and bounded replies do not authenticate the truth of successful content. |
| [SAF-T1703](https://github.com/secure-agentic-framework/saf-mcp/blob/d3d40297c478d2680d315399b6aaf317e5aa15b8/techniques/SAF-T1703/README.md) | One tool's metadata or result induces a later unsupported call across a tool or trust-domain boundary. | Direct operations do not chain external actions, but a surrounding host can still compose COPS output with other tools. |
| [SAF-T1901](https://github.com/secure-agentic-framework/saf-mcp/blob/d3d40297c478d2680d315399b6aaf317e5aa15b8/techniques/SAF-T1901/README.md) | Model-controlled context reaches an outbound webhook or HTTP path that returns a control response. | Direct COPS tools make no outbound calls; a compromised installation or future bridge needs separate network controls. |
| [SAF-T2106](https://github.com/secure-agentic-framework/saf-mcp/blob/d3d40297c478d2680d315399b6aaf317e5aa15b8/techniques/SAF-T2106/README.md) | Attacker-controlled records cross a write boundary into persistent retrieval memory and influence later context. | COPS lifecycle state is not retrieval memory, but sensitive durable records still require the #399 retirement and expiry controls. |

## Closure semantics

This crosswalk closes only the documentation reconciliation acceptance item in
#399, subject to exact-revision review. It does not prove that a technique is
impossible, qualify a live deployment, or accept residual risk. Transport PR
#400, capacity PR #401, and retention PR #402 have merged. The capacity
acceptance gate remains open because PR #401's one-store evidence does not prove
shared production topology. The required correction source and
migration/upgrade regressions remain a delivery dependency. Issue #399 must
record the correction PR, exact reviewed head, merge revision, exact
qualification, documentation
merge, final combined-main evidence, and residual dispositions.
Issue #334 remains independently governed by its own acceptance matrix, 12 scenarios,
distribution evidence, and human-review gate. Independent human threat-model
validation remains pending as a separate ongoing review item; neither this table,
automated validation, nor agent review accepts residual risk. It is separate from
implementation merge authorization and does not block already authorized implementation merges, but issue #399 remains open until the user
records the reviewer, date, accepted revision, and disposition of any findings.
