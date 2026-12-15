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
offline/delegation, operations, and Triad reservation indexes. The correction
and migration qualification are tracked in the delivery ledger below. Retention
PR #402 merged at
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

The final reviewer must evaluate each technique with its linked boundary and
the [B1-B9 disposition worksheet](../THREAT_MODEL.md#b1-b9-disposition-worksheet-for-all-76-pinned-techniques).
The [issue record](https://github.com/sodejm/cops/issues/399) carries the
documentation merge, exact combined-main SHA, and human dispositions.

### Correction delivery evidence ledger

| Evidence | Exact result or artifact |
| --- | --- |
| Initial transport and single-index cap | [#400](https://github.com/sodejm/cops/pull/400) merged at 06a1c15c9a88dc568b9cf6a1e6409f868cd7498d and [#401](https://github.com/sodejm/cops/pull/401) at 5e7c84cdd9451ef357972442960d46b0394eb6f5. #401 tested one store with namespace-like IDs. The production topology finding is addressed by #417. |
| Initial retention qualification | [#402](https://github.com/sodejm/cops/pull/402) merged at 4436224985df349e83f5e6a4e43f8f15988b7725 from 16ce1f89805596fa8c14bfe79f1f0cb794e9003e. Exact-head full local profile, wheel, bundle, and [hosted repository checks](https://github.com/sodejm/cops/actions/runs/49395668594) passed. |
| Shared-capacity correction | [#417](https://github.com/sodejm/cops/pull/417) merged at `1fac4133ed19d803b57c92d26345ad31d2f6f9bf` from signed source `ba80108c53a46f5548234d7ead350dae1b293f42`. [#399](https://github.com/sodejm/cops/issues/399) records the exact combined-main revision. |
| Exact source local qualification | The pinned draft push gate passed in 139.2 seconds. Full local qualification passed with 3,745 tests passed, 9 skipped, 2 deselected, 505 subtests passed, and 81% coverage. The offline wheel and standalone bundle passed bidirectional CLI/MCP replay and restart, clean-environment bundle replay, and tamper rejection. See the [correction PR](https://github.com/sodejm/cops/pull/417). |
| Exact source hosted qualification | [Repository checks](https://github.com/sodejm/cops/actions/runs/49569064211), [CodeQL](https://github.com/sodejm/cops/actions/runs/49569064113), [security and issue coverage](https://github.com/sodejm/cops/actions/runs/49569064265), [branch security](https://github.com/sodejm/cops/actions/runs/49569052530), and Snyk passed. All 18 inline review threads were resolved at merge. |
| Historical namespace review | [Public capacity regressions](../../tests/test_orchestration_public_capacity_preflight.py) verify same-checkout routing of imported request and run identities, changed runtime snapshots, checkout isolation, delegation acceptance, historical retention after denied first admission at full capacity, and committed reads while another writer holds rollback journals. They also verify same-directory legacy Operations and Triad continuation, snapshot drift, shared admission, terminal retirement, and expiration of the original key. [Shared capacity regressions](../../tests/test_orchestration_shared_capacity.py) cover a checkout that is also the installation root. |
| Late retirement review | [Run transition regression](../../tests/test_orchestration_store_retirement_review.py) fences a committed shared intent before the local marker with explicit and persisted capacity bindings. [Operator retry regression](../../tests/test_orchestration_retention_capacity.py) verifies exact recovery from a committed shared intent before the local marker, even after unrelated reservations change the preview. It also requires publication and slot release for an authenticated local tombstone already committed before interruption. |
| Crash recovery and first setup | [Sidecar regressions](../../tests/test_orchestration_immutable_read_sidecars.py) verify runtime recovery of a hot shared-pool rollback journal while operator preview preserves its bytes. [Migration tests](../../tests/test_orchestration_capacity_migration.py) cover private first-time POSIX state creation after digest and attestation validation. [Crash recovery tests](../../tests/test_orchestration_capacity_crash_recovery.py) verify preservation of imported retirement intents and their tombstone headroom. Preview treats a verified empty interrupted pool as uninitialized. Exact attested apply initializes it, while unexpected schema, invalid SQLite contents, and sidecars fail closed. |
| Runtime recovery and preview | [Public continuation regressions](../../tests/test_orchestration_public_capacity_preflight.py) cover recovery of the existing local reservation index and the canonical Triad shared pool while retirement preview preserves recovery state. [Retirement regressions](../../tests/test_orchestration_retention.py) cover the same read-only behavior during delegation classification. |
| Saved inventory semantic validation | [Crash recovery regressions](../../tests/test_orchestration_capacity_crash_recovery.py) verify malformed saved bindings, mismatched v4 pool or scope identities, and ambiguous identifiers fail closed in preview and apply before local upgrades. The alias fixtures assert byte preservation with an absent pool and with a persisted migration manifest. |
| Standard Codex Security scan | Complete, zero reportable findings in the four reviewed surfaces. Scan 6f85163a-0612-4728-9290-7135badab902 ran on a local-directory snapshot of functional source fb33ac8b86e7299fff6f1352483513cceb000d83 using extension 0.1.34 on 2026-12-15. The four surfaces were stdio framing and dispatch, supplied inputs and evidence output, capacity migration and crash retry, and retention preflight. Snapshot sha256:0a129a2fe9ef282ede64b3caf4495da84b228227d89e1d10f70d4d068d05b247. Manifest seal sha256:e6e638f627dea6d6d5b0d7ed157fc069f06fb9ec1fe7d1fb954c7fdef80a17ed. The native patch scan could not resolve the final worktree HEAD. The Standard result applies to the sealed predecessor. The reviewed source diff and exact local and hosted checks cover the final correction. |
| Documentation and human disposition | [#403](https://github.com/sodejm/cops/pull/403) integrates the worksheet and operator guidance. [#399](https://github.com/sodejm/cops/issues/399) records the exact documentation and containing-main revisions. The user's independent residual review is required for issue closure. |

**Correction source and regression selectors**

- [Run-store contract](../../specs/orchestration-run-store.spec.md) explains
  physical scope, v5 progress with original and upgraded identities and content
  digests, ready-v4 compatibility, private storage, and recovery.
- [Public capacity preflight](../../tests/test_orchestration_public_capacity_preflight.py)
  includes tests for unmocked shared checkout admission, omitted legacy stores
  on public lifecycle mutation and retention apply, capacity-bound Triad
  refusal before run creation, and explicitly unbound legacy Triad. [Triad
  workflow regressions](../../tests/test_triad_workflow.py) cover ordinary reopen
  with a persisted capacity binding and rejection of an unreadable index.
- [Shared capacity](../../tests/test_orchestration_shared_capacity.py) and the
  [native Windows guard](../../tests/test_orchestration_capacity_scope_windows.py)
  cover cross-root scope, final-slot races, partitioning and fail-closed scope
  handling.
- [Crash recovery](../../tests/test_orchestration_capacity_crash_recovery.py)
  includes exact-digest retry at durable checkpoints, valid-content mutation,
  same-path replacement, ready v4, partially imported migrating v4, empty
  lost-acknowledgement retry, preserved hot rollback journal, new WAL,
  hard-link and generated-column refusal, whole-batch tombstone headroom,
  and bounded public API input.
- [Capacity migration and reconciliation](../../tests/test_orchestration_capacity_migration.py)
  exercise the real operator path, exact-digest recovery, and reclamation of a
  headless pending admission intent. [Retention
  regressions](../../tests/test_orchestration_retention.py) cover crash-safe
  tombstones, authorization, saved-state classification, and read-only preview.
- Admission caps scope at 64 active or pending keys and 1,024 replay tombstones.
  Preflight bounds capture to 256 stores, 64 MiB per database image, 256 MiB
  total, 32 schema objects, and 8 MiB semantic material. The implementation
  bounds public entry payloads at 64 KiB. Limits and exact test names are
  linked from the source and tests at the correction head.

### B1: Supply, installation, and server identity

- **Status.** Partial. Local package, bundle, and declared runtime-input consistency are qualified.
- **Evidence.** The delivery ledger records exact-head package and bundle evidence. Review the [run-store trust contract](../../specs/orchestration-run-store.spec.md) and [inventory tests](../../tests/test_headless_inventory.py).
- **Owner and residual.** The package and deployment owner owns delivery provenance, binary identity, and same-user trust.
- **Closure gate.** Record the independent disposition in [#399](https://github.com/sodejm/cops/issues/399) and reassess when the boundary changes.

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

- **Status.** Partial. Local schemas and dispatch bind requests. Checkout-scoped admission and replay are qualified.
- **Evidence.** [Public preflight regressions](../../tests/test_orchestration_public_capacity_preflight.py), [migration and reconciliation](../../tests/test_orchestration_capacity_migration.py), and the [delivery ledger](#correction-delivery-evidence-ledger).
- **Owner and residual.** The repository owner owns local request binding and admission. The host owner owns stdio peer authority and bridge authorization.
- **Closure gate.** Record the independent disposition in [#399](https://github.com/sodejm/cops/issues/399) and reassess when the boundary changes.

### B5: Process, file, and secret input

- **Status.** Partial. Reviewed local request schemas and dispatch bound file and process input.
- **Evidence.** [Transport regressions](../../tests/test_mcp_transport.py), [run-store contract](../../specs/orchestration-run-store.spec.md), and [protected inventory preflight](../../tests/test_orchestration_capacity_crash_recovery.py).
- **Owner and residual.** The host owner owns installed-code integrity, secret and process isolation, and hostile same-user access.
- **Closure gate.** Record the independent disposition in [#399](https://github.com/sodejm/cops/issues/399) and reassess when the boundary changes.

### B6: Responses, peer content, and consumer context

- **Status.** Partial. Bounded response envelopes and sanitized protocol errors are qualified locally.
- **Evidence.** [Headless response regressions](../../tests/test_headless_tools_mcp.py), [transport regressions](../../tests/test_mcp_transport.py), and the [distribution ledger](#correction-delivery-evidence-ledger).
- **Owner and residual.** The consumer and host owner owns content trust, prompt injection, log handling, and downstream use.
- **Closure gate.** Record the independent disposition in [#399](https://github.com/sodejm/cops/issues/399) and reassess when the boundary changes.

### B7: Enumeration and collection

- **Status:** Covered for the finite local catalog; live discovery and external private-data collection are out of local scope.
- **Evidence:** [`cops/headless_inventory.py`](../../cops/headless_inventory.py) and [`tests/test_headless_inventory.py`](../../tests/test_headless_inventory.py) establish the declared finite inventory and absence of live discovery.
- **Owner and residual:** The repository owner owns catalog disclosure; an operator enabling live/private sources owns the new collection boundary.
- **Closure gate:** #399 delivery qualification covers only the present catalog. Reassess and obtain human review before enabling live discovery.

### B8: Outbound action, exfiltration, and impact

- **Status.** Partial. Direct operations use supplied data with declared no-execution and no-outbound behavior.
- **Evidence.** [Headless operation tests](../../tests/test_headless_tools.py) and the [headless interface contract](../../specs/headless-interface.spec.md).
- **Owner and residual.** The deployment owner owns network isolation, stdout and logging exposure, and any provider or bridge.
- **Closure gate.** Record the independent disposition in [#399](https://github.com/sodejm/cops/issues/399) and reassess when the boundary changes.

### B9: Persistent metadata, memory, and model corpus

- **Status.** Partial. Checkout-wide capacity, authenticated v5 migration and retry, reconciliation, and crash-safe retirement are qualified in local and hosted fixture tests.
- **Evidence.** See the [delivery ledger](#correction-delivery-evidence-ledger), [run-store contract](../../specs/orchestration-run-store.spec.md) and [operator procedures](../MCP.md#shared-lifecycle-capacity).
- **Owner and residual.** The repository owner owns state and replay integrity. Operators own scope, inventory custody and completeness, quiescence, backups, and the 1,024-tombstone availability limit.
- **Closure gate.** Record the independent disposition in [#399](https://github.com/sodejm/cops/issues/399) and reassess when the boundary changes.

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

The crosswalk supports the local stdio, source, and installed distribution
assessment. Deployment-specific risks require their own human review. Issue
[#399](https://github.com/sodejm/cops/issues/399) records the exact source,
documentation, and combined-main revisions, qualification, and residual
dispositions. The user must record the reviewer, date, accepted full revision,
and the disposition of every finding before #399 closes. Issue #334 keeps its
own acceptance, scenario, distribution, and review gates.
