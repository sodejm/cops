# Existing-code human review coverage

The inventory starts at `42cb017012934839702ce0b939a5cbc9193271ea`.
It covers all tracked first-party code, infrastructure, CI, agent instructions,
build scripts and release tooling. Include paths outside these rows and expand
each scope to an exact file list for the revision under review.

Justin Soderberg, the sole maintainer, identified himself as the human reviewer
for v0.1.0. The owner column records that assignment for affected release paths.
As of 2026-12-18, [#399](https://github.com/sodejm/cops/issues/399) records a completed
residual review for local stdio. Review of the v0.1.0 candidate remains open.
Include the `ask` dispatch and saved Foundry reader in candidate review.
Check clarification before file access, bounded JSON input, rejection of
inconsistent totals and exclusion of free text from output. Review case-level
detection output and SOC verification limits in both installed formats.

Authorization to merge a PR does not approve a release or accept a residual risk.

The [review policy](../ENGINEERING_REVIEW.md#retroactive-review-of-existing-code)
took effect on 2026-10-09 in [db4d03fe](https://github.com/sodejm/cops/commit/db4d03feb4f5c84a2ab3f2d5ab6de9ad84caaf41).
The 30-day triage date was 2026-11-08. This record does not establish
that triage finished by that date. The 90-day first-pass target is
2027-01-07. Review affected critical paths before release even if
the target date is later.

| ID | Scope | Status | Human owner | Deadline |
| --- | --- | --- | --- | --- |
| R1 | Plugin source → validators/generator → marketplace → installed agent and all implementing code/configuration/tests | Pending independent human review | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R2 | Operator decision → approval store → tool execution and all implementing code/configuration/tests | Pending independent human review | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R3 | Cloud integration → remote API / telemetry → agent and all implementing code/configuration/tests | Pending independent human review | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R4 | Canonical hunt skills → generated host adapters and all implementing code/configuration/tests | Pending independent human review | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-CI | All CI, dependencies, packaging, release, scripts and agent/tool authority | Pending independent human review | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-MODEL | Model catalog parser and advisor (`cops/routing/model_advisor.py`), both route CLIs, model-routing skills, issue preflight policy and associated tests | Pending independent human review | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-LAB | `cops/laboratory/**`, laboratory CLI and schemas, scenario-laboratory skill, and focused tests for durable evidence, atomic authorization replay, post-dispatch recovery, and cleanup/result binding | Pending independent human review | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-RUN | `cops/orchestration_store.py`, orchestration-run and MCP-response schemas, run-store spec and focused tests; checkout isolation, private SQLite storage, evidence integrity and no-dispatch boundary | Pending independent human security review of the exact revision | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-TRIAD | `cops/triad_workflow.py`, Triad workflow spec and unit/BDD acceptance; closed result bindings, bounded revision replay, objection retention, authorization-expansion escalation and installed-wheel recovery | Pending independent human security review of the exact revision; actor labels are not authenticated and completion grants no execution authority | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-HEADLESS | `cops/triad_operations.py`, `cops/triad_cli.py`, `cops/triad_mcp.py`, Triad lifecycle changes, CLI route, local stdio MCP framing, private idempotency reservation, headless spec, subprocess/BDD acceptance and wheel smoke for #334 | Independent agent security review and exact-revision evidence to be recorded in the PR; independent human review remains pending. Same-user caller isolation and role authentication are not provided; no execution authority is granted. | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-STATELESS-TOOLS | Stateless 19-operation registry and assessment/SOC/work engines, `tools` CLI route, local stdio MCP, schemas, headless spec, tests, and public/security documentation for issue #334 PR1 | Pending independent human security review of the exact integrated revision. Local deterministic evidence does not establish installed-wheel or live-provider qualification, source authenticity, same-user isolation, or execution authority. Catalog skill references are source-provenance labels, not runtime path guarantees. PR2 durable run/delegation controls and PR3 feature inventory are not included. | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-HEADLESS-RUN-DELEGATION | `cops/orchestration_store.py`, PR2 lifecycle service and registry changes, runtime configuration, `tools` CLI and local stdio MCP adapters, lifecycle schemas/specs/docs, and focused store/lifecycle/wheel acceptance for issue #334 PR2 | Pending independent human security review of the exact integrated revision. Automated source and installed-wheel evidence may establish bounded offline dispatch, one-RunStore claim/cancel/recover fencing, terminal-slot preservation, bounded runtime-snapshot drift rejection, private local storage and CLI/MCP restart behavior only in tested environments. The snapshot is not complete installed-environment attestation. This evidence does not establish authenticated peer identity, same-user isolation, native host integration, live-provider qualification, external execution authority, or PR3 standalone export. Specialist, skill, operation, scope and actor values remain untrusted labels. | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-HEADLESS-INVENTORY-EXPORT | Generated feature and operation catalogs, four operation schemas, 23 package manifests, inert `cops.features.list`/`cops.features.info`, standalone exporter and launcher, bundle manifest, issue #334 PR3 docs/specification, and focused generator/distribution acceptance | Pending independent human security review of the exact integrated revision. Automated evidence may establish the closed 28-operation, 278-feature-row and 23-package inventory, explicit unresolved declarations, `package_feature_complete: false`, deterministic export, and pre-import consistency checks only in tested source/wheel environments. Co-located hashes and POSIX modes are tamper/consistency evidence, not source provenance or authenticity; Windows mode protection depends on operator-managed ACLs. No authenticated transfer, hostile same-user isolation, native/live qualification or external execution authority is established. | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-PLAYBACK | Catalog demo declarations, `cops/portable.py`, package playback entry points and documentation, declared-input staging, sanitized dispatch evidence, Git configuration isolation, temporary artifact cleanup, retry-count assertions, Attack Path Windows handle-based I/O, and source/export semantic acceptance tests | Pending independent human review | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-VENDOR | SOC investigation workbench Sentinel snapshot, `vendor-lock.json`, synchronization and validation boundary, and focused tests | Pending independent human review | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-DQ-HEADLESS | General operations declaration, CLI and stdio MCP, Detection Quality lifecycle and evaluator, shared run-store changes, private reservations and process locks, replay and cross-transport acceptance for #361; typed specialist assignment, exact return oracle, claim fencing and installed-wheel acceptance for #362; shared coordinator extraction, Logging Advisor adapter, two synthetic contexts, three-claim budget, cancellation reasons and recovery acceptance for #363 | Independent agent review identified and drove a regression for report-detail substitution; exact-revision review evidence belongs in the PR. Independent human review remains pending; same-user isolation, independent specialist identity, production detection qualification and production logging coverage are not established. | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-DQ | Detection Quality request selection, Copilot tool and run ID handling, evaluator dispatch, checkpoint integrity and verified fixture report | Pending independent human review | Justin Soderberg | Before affected release |
| R-ORCH | Canonical orchestration profile, `cops/orchestration_adapters.py`, four generated host operator agents, 27 Copilot specialist projections, CLI integration, docs and acceptance tests for issue #385 | Pending independent human security review of the exact revision; generated instructions grant no new runtime authority | Justin Soderberg | Before affected release |
| R-REST | All remaining tracked first-party files; enumerate and reconcile against Git inventory | Pending independent human review | Justin Soderberg | First pass within 90 days |
| R236 | Foundry Agent Harness signed MCP authorization batch, peer/target fixtures, bounded JSON, canary evidence, portable integration, contracts and tests for issue #236 | Pending independent human security review of the exact revision before delivery, as required by issue #236; batch merge authorization does not waive this gate | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-EXPANSION | Routing features/classifier and context/preview, workflow contracts/runtime and purple-team rules, artifact assessors, raw forensic import/shared descriptor file boundaries, and API replay, report exporters, service laboratories, playbook generation and portable runtime vendoring, with associated schemas, catalog, fixtures and tests | Pending independent human security review of the exact integrated revision | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-WEBSOCKET | `cops/web_api/websocket.py`, shared pinned TCP/TLS/deadline and approval integration in `replay.py`, budget/metrics models, vendored equivalents, offline/acceptance gate separation and WebSocket fixtures/regressions | Pending independent human security review of the exact integrated revision | Justin Soderberg | Before affected release; triage within 30 days, first pass within 90 days |
| R-SAFE-MCP | Local COPS stdio transport, shared lifecycle capacity and retirement, and the pinned 76-technique assessment. [Delivery evidence](SAF_MCP_TRACEABILITY.md#correction-delivery-evidence-ledger) | Independent human code review remains pending wherever an owner-authorized merge has no recorded human review. Automated evidence is recorded by exact revision. | Justin Soderberg | Record findings and disposition by reviewed SHA. |
| R-SAFE-MCP-RESIDUAL | Local stdio residual model in `docs/THREAT_MODEL.md` and all 76 techniques in `docs/security/SAF_MCP_TRACEABILITY.md` | Reviewed 2026-12-15 at `0e96f3047806b83dcf3841499537f8bab8e44684`. The owner recorded the B1–B9 dispositions and raised no blocking finding in [#399](https://github.com/sodejm/cops/issues/399). | Justin Soderberg | Reassess on each boundary or evidence change and at release. Preserve the individual review triggers in the [worksheet](../THREAT_MODEL.md#final-399-human-review-packet). |

PRs [#400](https://github.com/sodejm/cops/pull/400),
[#401](https://github.com/sodejm/cops/pull/401), and
[#402](https://github.com/sodejm/cops/pull/402) delivered the initial transport,
per-store reservation cap, and retirement controls. The [shared-capacity
correction](https://github.com/sodejm/cops/pull/417) resolves the production
topology finding. See its exact revision, selectors, distribution gates, and
Codex Security scan record in the [delivery
ledger](SAF_MCP_TRACEABILITY.md#correction-delivery-evidence-ledger).
The owner accepted the residuals for the offline, host-launched interface only.
Native Windows shared capacity remains disabled pending platform review.
The owner must reassess changed surfaces, including subsequent admission changes
in [#421](https://github.com/sodejm/cops/pull/421). Code review, deployment
approval and the release decision each need their own evidence.

For each reviewed row, record exact paths, reviewed SHA, reviewer identity and
date, checks and evidence, findings, disposition, residual acceptance and expiry,
and the next review trigger. Record third-party provenance and review separately.
Review changed behavior under the [engineering review policy](../ENGINEERING_REVIEW.md).

## Installed Detection Quality reports

Before releasing [#428](https://github.com/sodejm/cops/issues/428), Justin
Soderberg will review the integrated revision under R1 and R-DQ. Review is
pending. Check the layout-specific example and rollback in
`cops/skill_install.py`, the evaluator's exclusive file creation and receipt
in `plugins/detection-hunting/detection-quality-workbench/detectionquality/cli.py`,
and the corresponding metadata and tests. Include retries against an input
or an existing report, simultaneous saves, and the possibility of a partial
file after an interrupted write. The operator controls the parent directory.

Include [#438](https://github.com/sodejm/cops/pull/438) in that review.
Check how `detectionquality/evaluator.py`, `detectionquality/cli.py` and
`scripts/run_demo.py` under the same workbench distinguish a mismatch
from missing fields. Confirm that a failed run cannot be mistaken for a
successful suite when an earlier report still exists.

## Sign-in review

Justin Soderberg will review [#439](https://github.com/sodejm/cops/pull/439),
[#441](https://github.com/sodejm/cops/pull/441) and
[#442](https://github.com/sodejm/cops/pull/442)
under R1 and R-STATELESS-TOOLS before release. Review is pending. Follow
the request and reply through `cops/workflows/signin_intake.py` and its
callers. Compare `tests/test_soc_signin_questions.py` with the
[observed limits](../verification/v0.1.0.md#sign-in-request-limits-on-18-december).
Check that changing the requested records cannot grant missing permission,
that a hold leaves the file closed and that the report preserves gaps.
Record the exact revision, affected files and any remaining risk.

Check advice-only requests, combined requests for review and advice, and
replies that retain a time limit. Compare the original and repeated
reports, including the handling of an existing destination. In the
[18 December results](../verification/v0.1.0.md#workbench-results-on-18-december),
the local model invented an integrity assurance, lost an approval question
and omitted seven detection cases. Assess the impact on decisions made
from summaries and record any necessary correction or control.

## Squad tooling inventory

`.squad/**`, generated client agents/MCP configuration and automatic orchestration
instructions introduce third-party Squad 2.0.0 contributor tooling. Provenance is
`github/squad` / `@bradygaster/squad-cli@2.0.0`; local policy adaptations are described
in `docs/SQUAD.md`. Independent human supply-chain and permission review is pending
under R-CI, owned by the maintainer before enabling optional hosted workflows or
expanding tooling permissions. No automated check closes this review obligation.
