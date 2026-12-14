# Issue #334: draft #370 reconciliation matrix

Current delivery baseline: PR #395 merged to `main` at
`0be5b8a67561690be31a85c8f0edb32d8f5f8e96`. The reconciled draft head remains
`223c715` and must be refreshed before final closure. This matrix distinguishes
verified delivery from planned replacement. `Pending` means no verified merge
SHA yet; a planned test name is not evidence that the behavior exists.

## Pending Phase A scope amendment

PR #396 Phase A proposes two corrections to the issue #334 replacement scope:
generic `cops.delegate.accept` becomes strictly one-use, and cancellation must
survive an active evaluator crash without rerunning the evaluation. Repository-
owner approval of that scope amendment is still pending. This matrix records the
proposed executable evidence without claiming that PR 2 is merged or that issue
#334 can close. PR 3's final all-twelve-scenario parity, the owner's scope
decision, and verified merge evidence remain required before any closure claim.

## Draft operation declarations

| Draft operation ID | Replacement in merged architecture | PR | Executable acceptance test | Main merge SHA |
| --- | --- | --- | --- | --- |
| `cops.assess.application_security` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.assess.foundry_security` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.assess.compliance_evidence` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.assess.forensic_evidence` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.assess.malware_static` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.assess.cloud_configuration` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.assess.supply_chain` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.assess.credential_history` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.assess.network_segmentation` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.assess.transport_identity` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.soc.validate` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.soc.next` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.soc.handoff` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.soc.import` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.soc.revise` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.soc.report` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.work.request` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.work.note` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.work.escalate` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops.run.create` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py::test_cli_discovery_is_inert_and_declares_all_pr2_operations tests/test_headless_lifecycle.py::test_each_offline_operation_runs_durably_across_cli_and_mcp` | Pending |
| `cops.run.status` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_cli_mcp_restart_uses_installation_owned_configuration` | Pending |
| `cops.run.resume` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_each_offline_operation_runs_durably_across_cli_and_mcp tests/test_headless_lifecycle.py::test_competing_resume_cancel_and_recover_are_fenced_across_processes tests/test_headless_lifecycle.py::test_installed_copy_dependency_drift_rejects_resume_before_execution` | Pending |
| `cops.run.cancel` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_competing_resume_cancel_and_recover_are_fenced_across_processes tests/test_headless_lifecycle.py::test_cancelled_active_evaluation_recovers_terminal_after_worker_crash_without_rerun` | Pending |
| `cops.run.recover` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_legacy_worker_run_cannot_be_read_or_advanced tests/test_headless_lifecycle.py::test_competing_resume_cancel_and_recover_are_fenced_across_processes tests/test_headless_lifecycle.py::test_crashed_boundary_claim_can_recover_and_preserve_terminal_capacity tests/test_headless_lifecycle.py::test_cancelled_active_evaluation_recovers_terminal_after_worker_crash_without_rerun` | Pending |
| `cops.delegate.prepare` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers tests/test_headless_lifecycle.py::test_state_capacity_is_shared_by_runs_and_delegations` | Pending |
| `cops.delegate.accept` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers` | Pending |
| `cops.features.list` | `cops/headless_inventory.py` + `cops/headless_operations.py` + shared adapters | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py tests/test_headless_distribution.py` | Pending |
| `cops.features.info` | `cops/headless_inventory.py` + `cops/headless_operations.py` + shared adapters | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py tests/test_headless_distribution.py` | Pending |

PR 2 also requires the real stdio MCP catalog parity, unsafe configuration and
storage rejection, shared 64-record run/delegation capacity, cross-process event
fencing and installed-wheel restart selectors in
`tests/test_headless_tools.py` and `tests/test_headless_lifecycle.py`. These are
focused acceptance paths; the merge-SHA column remains `Pending` until the PR2
revision is verified on `main`. In particular,
`test_crashed_boundary_claim_can_recover_and_preserve_terminal_capacity`
exercises queued 1021 → claim 1022 → recover 1023 → cancel 1024, while
`test_installed_copy_dependency_drift_rejects_resume_before_execution` covers
the bounded installed-runtime snapshot.
`test_cancelled_active_evaluation_recovers_terminal_after_worker_crash_without_rerun`
proves that an acknowledged cancellation remains attached to an active claim
across a worker crash and recovers terminal `cancelled` without reevaluation.
`test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers`
proves that one matching generic response wins and every identical, changed, or
concurrent later submission fails as `delegation_replayed` without changing the
saved receipt or history. This generic one-use rule is separate from PR #394's
Detection Quality specialist-return receipt, whose exact typed return redelivery
remains idempotent. These selectors do not establish
complete environment attestation, live-provider behavior, native-host
qualification, authenticated peer identity, or independent human review.

## Twelve draft session-plan acceptance scenarios

| # | Draft scenario and original test | Replacement | PR | Executable acceptance test | Main merge SHA |
| --- | --- | --- | --- | --- | --- |
| 1 | `tests/test_headless_operations.py::test_cli_equivalence_and_redacted_errors` | Shared tools CLI/service and stdio MCP | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| 2 | `tests/test_operation_runs.py::test_cli_restart_uses_installation_owned_configuration` | Shared RunStore extension and tools service | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_cli_mcp_restart_uses_installation_owned_configuration` | Pending |
| 3 | `tests/test_operation_runs.py::test_legacy_worker_run_cannot_be_read_or_advanced` | Shared RunStore extension and tools service | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_legacy_worker_run_cannot_be_read_or_advanced` | Pending |
| 4 | `tests/test_operation_runs.py::test_configuration_rejects_legacy_dispatch_settings_before_creating_state` | Shared RunStore extension and tools service | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_configuration_rejects_legacy_dispatch_settings_before_creating_state` | Pending |
| 5 | `tests/test_operation_delegation.py::test_operation_substitution_and_fake_authority_rejected` | Declaration-bound, strictly one-use delegation evidence; labels remain unauthenticated and confer no authority | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers` | Pending |
| 6 | `tests/test_headless_distribution.py::test_metadata_covers_all_catalog_packages_without_completion_claims` | Catalog generator, export and installed wheel | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_distribution.py` | Pending |
| 7 | `tests/test_headless_distribution.py::test_bundle_runs_real_soc_and_assessment_outside_repository` | Deterministic standalone export plus installed-wheel execution from outside the repository | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_distribution.py` | Pending |
| 8 | `tests/test_cops_mcp.py::test_optional_sdk_is_not_needed_for_discovery` | Existing standard-library stdio MCP | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools_mcp.py` | `0be5b8a` |
| 9 | `tests/step_defs/test_headless_agent_interface.py::test_worker_operations_are_unavailable` | No retired worker dispatch | PR 3 | `.venv/bin/python -m pytest -q tests/step_defs/test_headless_agent_interface.py` | Pending |
| 10 | `tests/test_copilot_entry.py::CopilotTests::test_one_chat_request` | Existing Copilot Detection Quality regression | PR 3 | `.venv/bin/python -m pytest -q tests/test_copilot_entry.py` | Pending |
| 11 | `tests/test_copilot_entry.py::CopilotTests::test_interrupted_chat_resumes` | Existing Copilot Detection Quality regression | PR 3 | `.venv/bin/python -m pytest -q tests/test_copilot_entry.py` | Pending |
| 12 | `tests/test_local_push_gate.py::PolicyTests::test_draft_review_workflow_requires_the_offline_pack_and_sbom` | Required aggregate CI gate | PR 3 | `.venv/bin/python -m pytest -q tests/test_local_push_gate.py::PolicyTests::test_draft_review_workflow_requires_the_offline_pack_and_sbom` | Pending |

## Substantive draft components

The draft introduced a parallel `cops/operations/` package and MCP server. The replacement locations below preserve the merged service, RunStore and transport. Paths are draft paths; rows group only files sharing one disposition. Each row has a runnable acceptance command, to be refined as implementation lands.

| Draft component | Disposition and replacement | PR | Executable acceptance test | Main merge SHA |
| --- | --- | --- | --- | --- |
| `cops/operations/catalog.py`, `contracts.py`, `service.py`, `exploration.py`, `cli.py`, `__init__.py`, `__main__.py` | Adapt closed schemas, 19 stateless handlers and task-only exploration into `cops/headless_operations.py` and existing CLI/MCP adapters | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops/_filesystem.py`, `cops/execution/filesystem.py` | Preserve merged `cops/evidence/filesystem.py` for no-symlink directory identity. Extend its existing interface only if PR 2 durable-run acceptance demonstrates a needed capability; do not move the helper into a parallel package. | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_cli_mcp_restart_uses_installation_owned_configuration tests/test_offline_research.py` | Pending |
| `cops/operations/runtime.py`, `runs.py` | Replace the parallel lifecycle with `cops/operations_lifecycle.py` over one bounded, private `cops/orchestration_store.py`; request/result binding and claim, cancellation and recovery events share that store | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py tests/test_orchestration_store.py` | Pending |
| `cops/operations/delegation.py` | Reimplement bounded preparation and strictly one-use generic acceptance against packaged declarations and the shared store. Specialist, skill, scope and operation IDs are untrusted binding labels, not authenticated resolver output or execution authority. | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers` | Pending |
| `cops/operations/inventory.py`, `metadata.py`, `bundle.py` | Regenerate reviewed feature mappings and a deterministic standalone export through the merged packaging graph; prove all final acceptance scenarios outside the repository | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py tests/test_headless_distribution.py` | Pending |
| `cops/mcp/server.py`, `__init__.py`, `__main__.py` | Replace duplicate server with existing `cops/operations_mcp.py` stdio transport | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops/cli.py` | Add the `tools` route through the existing CLI parser while preserving `operations`, `triad`, Copilot and installed-console behavior | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py tests/test_operations_headless.py tests/test_copilot_entry.py` | `0be5b8a` |
| `catalog/operations.json`; `catalog/schemas/operation-request.schema.json`, `catalog/schemas/operation-result.schema.json`, `catalog/schemas/operation-run.schema.json`, `catalog/schemas/operation.schema.json` | Regenerate versioned declaration and request/result schemas from reviewed registry | PR 1/3 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_inventory.py` | Pending |
| `catalog/features.json`; 23 `org.cops/operations.json` plugin manifests | Regenerate mapped features and per-package metadata only after behavioral verification | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py` | Pending |
| `scripts/check_headless_operations.py`, `scripts/agent/check.py`, `Makefile` | Conformance, catalog freshness and package checks through existing check targets | PR 3 | `make check-headless PYTHON=.venv/bin/python` | Pending |
| `.github/workflows/repository-contract.yml` | Add headless prerequisite to required validate aggregate without weakening existing jobs | PR 3 | `.venv/bin/python -m pytest -q tests/test_local_push_gate.py` | Pending |
| `docs/HEADLESS_AGENT_WORKFLOWS.md`, `docs/SECURITY_MODEL.md`, `docs/THREAT_MODEL.md`, `specs/headless-interface.spec.md`, `specs/features/headless_run_delegation.feature`, `docs/session-plans/issue334-offline-lifecycle.json` | Update operator, security, threat, spec, feature and handoff docs for the merged implementation | PR 1/2/3 | `make check-docs validate-contract PYTHON=.venv/bin/python` | Pending |
| `.specify/project-context.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `README.md` | Reconcile project context, architecture, change history, contributor gate and user instructions with implemented stages; preserve existing contracts and avoid release claims | PR 1/2/3 | `make check-docs validate-contract PYTHON=.venv/bin/python` | Pending |
| `tests/test_headless_operations.py`, `test_cops_mcp.py`, `test_operation_runs.py`, `test_operation_delegation.py`, `test_operation_inventory.py`, `test_headless_distribution.py`, `tests/step_defs/test_headless_agent_interface.py` | Port behavioral assertions to public interfaces and merged storage; keep original acceptance equivalence | PR 1/2/3 | `make check-headless PYTHON=.venv/bin/python` | Pending |
| `tests/test_local_push_gate.py` | Retain the exact-push and draft-review enforcement tests while adding the new headless prerequisite in PR 3 | PR 3 | `.venv/bin/python -m pytest -q tests/test_local_push_gate.py` | Pending |
| `pyproject.toml` optional MCP SDK and `requirements-mcp.txt` if present | Exclude duplicate SDK dependency; standard-library stdio transport remains the supported path | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools_mcp.py` | `0be5b8a` |

PR 3 is the final #334 delivery slice: it must provide `cops.features.list`,
`cops.features.info`, deterministic standalone export, and executable parity for
all twelve scenarios above. No supported offline behavior remains deferred after
that slice. Draft-only agent skills and vendor adapter churn outside these
offline components require a fresh final diff review. They do not confer
operation behavior or execution authority and are not implicitly adopted.
Review every changed draft file before #370 closure.
Issue #334 closure also requires repository-owner approval of the pending Phase
A scope amendment and verified delivery evidence for every remaining PR 2 and
PR 3 row; this document does not assert either condition has been satisfied.
