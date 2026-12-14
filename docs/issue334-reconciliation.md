# Issue #334: draft #370 reconciliation matrix

Current delivery baseline: PR #395 merged to `main` at
`0be5b8a67561690be31a85c8f0edb32d8f5f8e96`, and PR #396 merged at
`a8a84d9ac25ada5eaca3529d42f93e2034ad8e97`. The reconciled draft head remains
`223c715` and must be refreshed before final closure. This matrix distinguishes
verified delivery from planned replacement. `Pending` means no verified merge
SHA yet; a planned test name is not evidence that the behavior exists.

## Pending retired-execution scope amendment

PR #396 delivered strict one-use generic delegation and cancellation recovery
after an active evaluator crash. Those implemented corrections do not resolve a
separate proposed amendment to the issue #334 closure scope. That amendment
would treat ADR 0002 retired execution and remote-worker capabilities as
explicitly unsupported and outside the v0.1.0 runtime scope, rather than require
them for 23-package feature completeness, while retaining their documented
interface and data declarations. Repository-owner approval has not been given.
Issue #334 therefore remains open until the owner approves that amendment or the
original execution scope is implemented, and until PR3 has verified final
all-twelve-scenario parity.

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
| `cops.run.create` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py::test_cli_discovery_is_inert_and_declares_all_pr2_operations tests/test_headless_lifecycle.py::test_each_offline_operation_runs_durably_across_cli_and_mcp` | `a8a84d9` |
| `cops.run.status` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_cli_mcp_restart_uses_installation_owned_configuration` | `a8a84d9` |
| `cops.run.resume` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_each_offline_operation_runs_durably_across_cli_and_mcp tests/test_headless_lifecycle.py::test_competing_resume_cancel_and_recover_are_fenced_across_processes tests/test_headless_lifecycle.py::test_installed_copy_dependency_drift_rejects_resume_before_execution` | `a8a84d9` |
| `cops.run.cancel` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_competing_resume_cancel_and_recover_are_fenced_across_processes tests/test_headless_lifecycle.py::test_cancelled_active_evaluation_recovers_terminal_after_worker_crash_without_rerun` | `a8a84d9` |
| `cops.run.recover` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_legacy_worker_run_cannot_be_read_or_advanced tests/test_headless_lifecycle.py::test_competing_resume_cancel_and_recover_are_fenced_across_processes tests/test_headless_lifecycle.py::test_crashed_boundary_claim_can_recover_and_preserve_terminal_capacity tests/test_headless_lifecycle.py::test_cancelled_active_evaluation_recovers_terminal_after_worker_crash_without_rerun` | `a8a84d9` |
| `cops.delegate.prepare` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers tests/test_headless_lifecycle.py::test_state_capacity_is_shared_by_runs_and_delegations` | `a8a84d9` |
| `cops.delegate.accept` | `cops/operations_lifecycle.py` + one `cops/orchestration_store.py` + shared registry/adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers` | `a8a84d9` |
| `cops.features.list` | `cops/headless_inventory.py` + `cops/headless_operations.py` + shared adapters | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py::test_feature_inventory_covers_exactly_the_23_catalog_packages_without_completion_claims tests/test_headless_inventory.py::test_dynamic_and_unresolved_declarations_remain_explicitly_unsupported` | Pending |
| `cops.features.info` | `cops/headless_inventory.py` + `cops/headless_operations.py` + shared adapters | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py::test_feature_inventory_covers_exactly_the_23_catalog_packages_without_completion_claims tests/test_headless_inventory.py::test_generated_metadata_is_closed_current_and_truthful` | Pending |

PR 2 also requires the real stdio MCP catalog parity, unsafe configuration and
storage rejection, shared 64-record run/delegation capacity, cross-process event
fencing and installed-wheel restart selectors in
`tests/test_headless_tools.py` and `tests/test_headless_lifecycle.py`. These are
focused acceptance paths merged in `a8a84d9`. In particular,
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

| # | Historical draft scenario label | Replacement | PR | Executable acceptance test | Main merge SHA |
| --- | --- | --- | --- | --- | --- |
| 1 | CLI equivalence and redacted errors | Shared tools CLI/service and stdio MCP | PR 1/3 | `.venv/bin/python -m pytest -q tests/test_headless_tools_mcp.py::test_cli_and_stdio_mcp_return_equivalent_operation_envelopes tests/test_headless_tools_mcp.py::test_stdio_mcp_rejects_unknown_and_sanitizes_private_arguments` | Pending |
| 2 | Installation-owned restart | Shared RunStore extension and tools service | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_cli_mcp_restart_uses_installation_owned_configuration` | `a8a84d9` |
| 3 | Legacy worker-run isolation | Shared RunStore extension and tools service | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_legacy_worker_run_cannot_be_read_or_advanced` | `a8a84d9` |
| 4 | Legacy dispatch configuration rejection | Shared RunStore extension and tools service | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_configuration_rejects_legacy_dispatch_settings_before_creating_state` | `a8a84d9` |
| 5 | Delegation substitution and false-authority rejection | Declaration-bound, strictly one-use delegation evidence; labels remain unauthenticated and confer no authority | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers` | `a8a84d9` |
| 6 | Metadata coverage without completion claims | Catalog generator, export and installed wheel | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_distribution.py::test_metadata_covers_all_catalog_packages_without_completion_claims` | Pending |
| 7 | Real SOC and assessment bundle outside the repository | Deterministic standalone export plus installed-wheel execution from outside the repository | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_distribution.py::test_bundle_runs_real_soc_and_assessment_outside_repository` | Pending |
| 8 | Optional-SDK-independent discovery | Existing standard-library stdio MCP | PR 1/3 | `.venv/bin/python -m pytest -q tests/test_headless_tools_mcp.py::test_stdio_mcp_discovery_is_inert_without_optional_sdk` | Pending |
| 9 | Retired worker operations remain unavailable | No retired worker dispatch | PR 3 | `.venv/bin/python -m pytest -q tests/step_defs/test_headless_agent_interface.py::test_worker_operations_are_unavailable` | Pending |
| 10 | One Copilot chat request | Existing Copilot Detection Quality regression | PR 3 | `.venv/bin/python -m pytest -q tests/test_copilot_entry.py::CopilotTests::test_one_chat_request` | Pending |
| 11 | Interrupted Copilot chat resumes | Existing Copilot Detection Quality regression | PR 3 | `.venv/bin/python -m pytest -q tests/test_copilot_entry.py::CopilotTests::test_interrupted_chat_resumes` | Pending |
| 12 | Draft-review workflow requires offline-pack and SBOM prerequisites | Required aggregate CI gate | PR 3 | `.venv/bin/python -m pytest -q tests/test_local_push_gate.py::PolicyTests::test_draft_review_workflow_requires_the_offline_pack_and_sbom` | Pending |

The final PR3 evidence must also include the focused inventory and distribution
regressions below. Their names record the required observation; they are not a
merge or closure claim:

- `tests/test_headless_inventory.py::test_feature_inventory_covers_exactly_the_23_catalog_packages_without_completion_claims`
- `tests/test_headless_inventory.py::test_dynamic_and_unresolved_declarations_remain_explicitly_unsupported`
- `tests/test_headless_inventory.py::test_generated_metadata_is_closed_current_and_truthful`
- `tests/test_headless_inventory.py::test_feature_query_rejects_unknown_identifiers_without_path_disclosure`
- `tests/test_headless_distribution.py::test_standalone_export_is_deterministic_and_states_consistency_not_authenticity`
- `tests/test_headless_distribution.py::test_bundle_verification_rejects_tampering_before_import`
- `tests/test_headless_distribution.py::test_export_rejects_unsafe_destinations_without_partial_writes`
- `tests/test_headless_distribution.py::test_bundle_runs_work_run_and_delegation_across_cli_mcp_restart`
- `tests/test_headless_distribution.py::test_foreign_directory_wheel_exports_bundle_with_work_run_and_delegation`

The reviewed inventory target is 28 operation declarations, 273 feature rows
across the 23 catalog packages plus `cops-core`, including 40 assessment cases
and six SOC actions. One dynamic CLI declaration remains unresolved and
explicitly unsupported, so `package_feature_complete` remains false. These
counts establish catalog consistency only; they do not authenticate the
distribution or approve the pending scope amendment.

## Substantive draft components

The draft introduced a parallel `cops/operations/` package and MCP server. The replacement locations below preserve the merged service, RunStore and transport. Paths are draft paths; rows group only files sharing one disposition. Each row has a runnable acceptance command, to be refined as implementation lands.

| Draft component | Disposition and replacement | PR | Executable acceptance test | Main merge SHA |
| --- | --- | --- | --- | --- |
| `cops/operations/catalog.py`, `contracts.py`, `service.py`, `exploration.py`, `cli.py`, `__init__.py`, `__main__.py` | Adapt closed schemas, 19 stateless handlers and task-only exploration into `cops/headless_operations.py` and existing CLI/MCP adapters | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops/_filesystem.py`, `cops/execution/filesystem.py` | Preserve merged `cops/evidence/filesystem.py` for no-symlink directory identity; the PR2 lifecycle uses the merged helper rather than a parallel filesystem package. | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_cli_mcp_restart_uses_installation_owned_configuration tests/test_offline_research.py` | `a8a84d9` |
| `cops/operations/runtime.py`, `runs.py` | Replace the parallel lifecycle with `cops/operations_lifecycle.py` over one bounded, private `cops/orchestration_store.py`; request/result binding and claim, cancellation and recovery events share that store | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py tests/test_orchestration_store.py` | `a8a84d9` |
| `cops/operations/delegation.py` | Reimplement bounded preparation and strictly one-use generic acceptance against packaged declarations and the shared store. Specialist, skill, scope and operation IDs are untrusted binding labels, not authenticated resolver output or execution authority. | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers` | `a8a84d9` |
| `cops/operations/inventory.py`, `cops/operations/metadata.py`, `cops/operations/bundle.py` | Replace these parallel draft modules with `cops/headless_inventory.py`, `cops/headless_metadata.py` and `cops/headless_export.py`; regenerate reviewed feature mappings and deterministic standalone export through the merged packaging graph and prove final acceptance outside the repository | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py::test_generated_metadata_is_closed_current_and_truthful tests/test_headless_distribution.py::test_standalone_export_is_deterministic_and_states_consistency_not_authenticity tests/test_headless_distribution.py::test_bundle_verification_rejects_tampering_before_import` | Pending |
| `cops/mcp/server.py`, `__init__.py`, `__main__.py` | Replace duplicate server with existing `cops/operations_mcp.py` stdio transport | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops/cli.py` | Add the `tools` route through the existing CLI parser while preserving `operations`, `triad`, Copilot and installed-console behavior | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py tests/test_operations_headless.py tests/test_copilot_entry.py` | `0be5b8a` |
| `catalog/operations.json`; `catalog/schemas/operation-request.schema.json`, `catalog/schemas/operation-result.schema.json`, `catalog/schemas/operation-run.schema.json`, `catalog/schemas/operation.schema.json` | Regenerate versioned declaration and request/result schemas from reviewed registry | PR 1/3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py::test_generated_metadata_is_closed_current_and_truthful` | Pending |
| `catalog/features.json`; 25 draft `org.cops/operations.json` plugin manifests | Regenerate mapped features and manifests for the 23 currently installed catalog packages only after behavioral verification. The draft-only `compliance-posture-workbench`, `cloud-posture-workbench`, `supply-chain-cicd-workbench` and `tls-crypto-workbench` directories do not exist in the current packaging graph; current `governance-evidence-workbench` and `artifact-security-workbench` are included. One dynamic declaration remains unsupported and `package_feature_complete` stays false. | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py::test_feature_inventory_covers_exactly_the_23_catalog_packages_without_completion_claims tests/test_headless_inventory.py::test_dynamic_and_unresolved_declarations_remain_explicitly_unsupported` | Pending |
| `scripts/check_headless_operations.py`, `scripts/agent/check.py`, `Makefile` | Replace the draft check script with `scripts/agent/check_headless_operations.py`; run conformance, catalog freshness and package checks through existing check targets | PR 3 | `.venv/bin/python scripts/agent/check_headless_operations.py && make check-headless PYTHON=.venv/bin/python` | Pending |
| `.github/workflows/repository-contract.yml` | Add headless prerequisite to required validate aggregate without weakening existing jobs | PR 3 | `.venv/bin/python -m pytest -q tests/test_local_push_gate.py` | Pending |
| `docs/HEADLESS_AGENT_WORKFLOWS.md`, `docs/SECURITY_MODEL.md`, `docs/THREAT_MODEL.md`, `specs/headless-agent-interface.spec.md`, `specs/features/headless_agent_interface.feature`, `docs/session-plans/headless-offline-entry.json` | Update operator, security, threat, spec, feature and handoff docs for the merged implementation; retain the successor reconciliation and PR-specific handoffs | PR 1/2/3 | `make check-docs validate-contract PYTHON=.venv/bin/python` | Pending |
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
Issue #334 closure also requires repository-owner approval of the pending
retired-execution scope amendment, or implementation of the original execution
scope, plus verified delivery evidence for every remaining PR3 row. This
document does not assert either condition has been satisfied.
