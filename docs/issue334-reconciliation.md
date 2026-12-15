# Issue #334 draft #370 reconciliation matrix

[Issue #334](https://github.com/sodejm/cops/issues/334) covers the v0.1.0 local
CLI and stdio MCP harness. [Draft #370](https://github.com/sodejm/cops/pull/370)
closed unmerged at `223c71523f3e7970dd231d9dfd46cc868b5e9e18`. The tables
account for its 28 operation IDs, twelve acceptance scenarios and 75 changed
files, including 25 draft package manifests. The merge column identifies the
successor that delivered the behavior or integrated the check on `main`.
The commands below include later regression tests for the current implementation.

- PR 1 [#395](https://github.com/sodejm/cops/pull/395) delivered 19 stateless operations at `0be5b8a67561690be31a85c8f0edb32d8f5f8e96`.
- PR 2 [#396](https://github.com/sodejm/cops/pull/396) delivered seven lifecycle and delegation operations at `a8a84d9ac25ada5eaca3529d42f93e2034ad8e97`.
- PR 3 [#397](https://github.com/sodejm/cops/pull/397) delivered two inventory operations, standalone export and integrated conformance at `0045a67b6450a6662d65f89a49462c36d1118e70`.

[ADR 0002](decisions/0002-lab-engine-retirement.md) records the retirement of
lab execution. Controlled execution and remote workers remain unavailable.
Remote work is tracked separately under v0.2.0 in [#64](https://github.com/sodejm/cops/issues/64)
and [#283](https://github.com/sodejm/cops/issues/283). No operation grants
execution or approval authority.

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
| `cops.features.list` | `cops/headless_inventory.py` + `cops/headless_operations.py` + shared adapters | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py::test_feature_inventory_covers_exactly_the_23_catalog_packages_without_completion_claims tests/test_headless_inventory.py::test_dynamic_and_unresolved_declarations_remain_explicitly_unsupported` | `0045a67` |
| `cops.features.info` | `cops/headless_inventory.py` + `cops/headless_operations.py` + shared adapters | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py::test_feature_inventory_covers_exactly_the_23_catalog_packages_without_completion_claims tests/test_headless_inventory.py::test_generated_metadata_is_closed_current_and_truthful` | `0045a67` |

The lifecycle and tools suites cover CLI and stdio parity, configuration and
storage rejection, the shared limit of 64 active or pending records per
checkout, cross-process fencing and installed-wheel restart.
`test_sqlite_lock_contention_is_busy_while_corruption_remains_integrity`
distinguishes retryable contention from damaged state.
`test_crashed_boundary_claim_can_recover_and_preserve_terminal_capacity`
exercises queued 1021 → claim 1022 → recover 1023 → cancel 1024, while
`test_installed_copy_dependency_drift_rejects_resume_before_execution` covers
the bounded installed-runtime snapshot.
`test_cancelled_active_evaluation_recovers_terminal_after_worker_crash_without_rerun`
proves that an acknowledged cancellation remains attached to an active claim
across a worker crash and recovers terminal `cancelled` without reevaluation.
`test_delegation_rejects_substituted_binding_before_acceptance` checks that
a changed skill binding, scope or unauthorized peer fields leave the original
request usable. `test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers`
checks the operation binding and proves that one matching generic response wins and every identical, changed, or
concurrent later submission fails as `delegation_replayed` without changing the
saved receipt or history. This generic one-use rule is separate from PR #394's
Detection Quality specialist-return receipt, whose exact typed return redelivery
remains idempotent. These selectors do not establish
complete environment attestation, live-provider behavior, native-host
qualification, authenticated peer identity, or independent human review.

## Twelve draft session-plan acceptance scenarios

| # | Historical draft scenario label | Replacement | PR | Executable acceptance test | Main merge SHA |
| --- | --- | --- | --- | --- | --- |
| 1 | CLI equivalence and redacted errors | Shared tools CLI/service and stdio MCP | PR 1/3 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py::test_cli_malformed_input_is_bounded_sanitized_protocol_json tests/test_headless_tools_mcp.py::test_cli_and_stdio_mcp_return_equivalent_operation_envelopes tests/test_headless_tools_mcp.py::test_stdio_mcp_rejects_unknown_and_sanitizes_private_arguments` | `0045a67` |
| 2 | Installation-owned restart | Shared RunStore extension and tools service | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_cli_mcp_restart_uses_installation_owned_configuration` | `a8a84d9` |
| 3 | Legacy worker-run isolation | Shared RunStore extension and tools service | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_legacy_worker_run_cannot_be_read_or_advanced` | `a8a84d9` |
| 4 | Legacy dispatch configuration rejection | Shared RunStore extension and tools service | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_configuration_rejects_legacy_dispatch_settings_before_creating_state` | `a8a84d9` |
| 5 | Delegation substitution and false-authority rejection | Declaration-bound, strictly one-use delegation evidence; labels remain unauthenticated and confer no authority | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers tests/test_headless_lifecycle.py::test_delegation_rejects_substituted_binding_before_acceptance` | `a8a84d9` |
| 6 | Metadata coverage without completion claims | Catalog generator, export and installed wheel | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_distribution.py::test_metadata_covers_all_catalog_packages_without_completion_claims tests/test_headless_inventory.py::test_dynamic_and_unresolved_declarations_remain_explicitly_unsupported` | `0045a67` |
| 7 | Real SOC and assessment bundle outside the repository | Deterministic standalone export plus installed-wheel execution from outside the repository | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_distribution.py::test_bundle_runs_real_soc_and_assessment_outside_repository` | `0045a67` |
| 8 | Optional-SDK-independent discovery | Existing standard-library stdio MCP | PR 1/3 | `.venv/bin/python -m pytest -q tests/test_headless_tools_mcp.py::test_stdio_mcp_discovery_is_inert_without_optional_sdk` | `0045a67` |
| 9 | Retired worker operations remain unavailable | Removed command, absent catalog entries and rejected controlled submission | PR 3 | `.venv/bin/python -m pytest -q tests/step_defs/test_headless_agent_interface.py::test_worker_operations_are_unavailable` | `0045a67` |
| 10 | One Copilot chat request | Existing Copilot Detection Quality regression | PR 3 | `.venv/bin/python -m pytest -q tests/test_copilot_entry.py::CopilotTests::test_one_chat_request` | `0045a67` |
| 11 | Interrupted Copilot chat resumes | Existing Copilot Detection Quality regression | PR 3 | `.venv/bin/python -m pytest -q tests/test_copilot_entry.py::CopilotTests::test_interrupted_chat_resumes` | `0045a67` |
| 12 | Draft-review workflow requires offline-pack and SBOM prerequisites | All four required jobs on draft and ready PRs | PR 3 | `.venv/bin/python -m pytest -q tests/test_local_push_gate.py::PolicyTests::test_draft_review_workflow_requires_the_offline_pack_and_sbom` | `0045a67` |

Scenario 9 checks both the removed worker command and rejection of
`cops.controlled.submit` as `unknown_operation` without writing caller files.
Scenario 12 retains the draft's prerequisites under the current CI policy.
On draft and ready PRs, `validate` always evaluates all four jobs
(`offline-pack`, `portability-smoke`, `sbom` and `headless-conformance`).
Only four successes pass. The policy test covers all 256 result combinations.
The full `make check` runs separately from this aggregate.

Additional inventory and distribution regressions cover the following boundaries.

- `tests/test_headless_inventory.py::test_feature_inventory_covers_exactly_the_23_catalog_packages_without_completion_claims`
- `tests/test_headless_inventory.py::test_dynamic_and_unresolved_declarations_remain_explicitly_unsupported`
- `tests/test_headless_inventory.py::test_generated_metadata_is_closed_current_and_truthful`
- `tests/test_headless_inventory.py::test_feature_query_rejects_unknown_identifiers_without_path_disclosure`
- `tests/test_headless_distribution.py::test_standalone_export_is_deterministic_and_states_consistency_not_authenticity`
- `tests/test_headless_distribution.py::test_bundle_verification_rejects_tampering_before_import`
- `tests/test_headless_distribution.py::test_export_rejects_unsafe_destinations_without_partial_writes`
- `tests/test_headless_distribution.py::test_bundle_runs_work_run_and_delegation_across_cli_mcp_restart`
- `tests/test_headless_distribution.py::test_foreign_directory_wheel_exports_bundle_with_work_run_and_delegation`

The current catalog has 28 operation declarations and 273 feature rows across
23 packages and `cops-core`. Of these rows, 28 are implemented, 40 are
externally delegated and 205 are unsupported. One unresolved dynamic CLI
declaration remains explicitly unsupported. `package_feature_complete` stays
false. These counts describe the catalog and cannot authenticate the distribution.

## Substantive draft components

The draft introduced a parallel `cops/operations/` package and MCP server. The replacement locations below preserve the merged service, RunStore and transport. Paths are draft paths; rows group only files sharing one disposition. Each row has a runnable acceptance command.

| Draft component | Disposition and replacement | PR | Executable acceptance test | Main merge SHA |
| --- | --- | --- | --- | --- |
| `cops/operations/catalog.py`, `contracts.py`, `service.py`, `exploration.py`, `cli.py`, `__init__.py`, `__main__.py` | Adapt closed schemas, 19 stateless handlers and task-only exploration into `cops/headless_operations.py` and existing CLI/MCP adapters | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops/_filesystem.py`, `cops/execution/filesystem.py` | Preserve merged `cops/evidence/filesystem.py` for no-symlink directory identity; the PR2 lifecycle uses the merged helper rather than a parallel filesystem package. | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_cli_mcp_restart_uses_installation_owned_configuration tests/test_offline_research.py` | `a8a84d9` |
| `cops/operations/runtime.py`, `runs.py` | Replace the parallel lifecycle with `cops/operations_lifecycle.py` over one bounded, private `cops/orchestration_store.py`; request/result binding and claim, cancellation and recovery events share that store | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py tests/test_orchestration_store.py` | `a8a84d9` |
| `cops/operations/delegation.py` | Reimplement bounded preparation and strictly one-use generic acceptance against packaged declarations and the shared store. Specialist, skill, scope and operation IDs are untrusted binding labels, not authenticated resolver output or execution authority. | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_lifecycle.py::test_delegation_accept_is_strictly_one_use_across_cli_mcp_and_competing_writers` | `a8a84d9` |
| `cops/operations/inventory.py`, `cops/operations/metadata.py`, `cops/operations/bundle.py` | Replace these parallel draft modules with `cops/headless_inventory.py`, `cops/headless_metadata.py` and `cops/headless_export.py`; regenerate reviewed feature mappings and deterministic standalone export through the merged packaging graph and prove final acceptance outside the repository | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py::test_generated_metadata_is_closed_current_and_truthful tests/test_headless_distribution.py::test_standalone_export_is_deterministic_and_states_consistency_not_authenticity tests/test_headless_distribution.py::test_bundle_verification_rejects_tampering_before_import` | `0045a67` |
| `cops/mcp/server.py`, `__init__.py`, `__main__.py` | Replace duplicate server with existing `cops/operations_mcp.py` stdio transport | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools_mcp.py` | `0be5b8a` |
| `cops/cli.py` | Add the `tools` route through the existing CLI parser while preserving `operations`, `triad`, Copilot and installed-console behavior | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py tests/test_operations_headless.py tests/test_copilot_entry.py` | `0be5b8a` |
| `catalog/operations.json`; `catalog/schemas/operation-request.schema.json`, `catalog/schemas/operation-result.schema.json`, `catalog/schemas/operation-run.schema.json`, `catalog/schemas/operation.schema.json` | Regenerate versioned declaration and request/result schemas from reviewed registry | PR 1/3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py::test_generated_metadata_is_closed_current_and_truthful` | `0045a67` |
| `catalog/features.json`; 25 draft `org.cops/operations.json` plugin manifests | Regenerate mapped features and manifests for the 23 currently installed catalog packages only after behavioral verification. The draft-only `compliance-posture-workbench`, `cloud-posture-workbench`, `supply-chain-cicd-workbench` and `tls-crypto-workbench` directories do not exist in the current packaging graph; current `governance-evidence-workbench` and `artifact-security-workbench` are included. One dynamic declaration remains unsupported and `package_feature_complete` stays false. | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py::test_feature_inventory_covers_exactly_the_23_catalog_packages_without_completion_claims tests/test_headless_inventory.py::test_dynamic_and_unresolved_declarations_remain_explicitly_unsupported` | `0045a67` |
| `scripts/check_headless_operations.py`, `scripts/agent/check.py`, `Makefile` | Replace the draft check script with `scripts/agent/check_headless_operations.py`; run conformance, catalog freshness and package checks through existing check targets | PR 3 | `.venv/bin/python scripts/agent/check_headless_operations.py && make check-headless PYTHON=.venv/bin/python` | `0045a67` |
| `.github/workflows/repository-contract.yml` | Add headless prerequisite to required validate aggregate without weakening existing jobs | PR 3 | `.venv/bin/python -m pytest -q tests/test_local_push_gate.py` | `0045a67` |
| `docs/HEADLESS_AGENT_WORKFLOWS.md`, `docs/SECURITY_MODEL.md`, `docs/THREAT_MODEL.md`, `specs/headless-agent-interface.spec.md`, `specs/features/headless_agent_interface.feature`, `docs/session-plans/headless-offline-entry.json` | Update operator, security, threat, spec, feature and handoff docs for the merged implementation; retain the successor reconciliation and PR-specific handoffs | PR 1/2/3 | `make check-docs validate-contract PYTHON=.venv/bin/python` | `0045a67` |
| `.specify/project-context.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `README.md` | Reconcile project context, architecture, change history, contributor gate and user instructions with implemented stages; preserve existing contracts and avoid release claims | PR 1/2/3 | `make check-docs validate-contract PYTHON=.venv/bin/python` | `0045a67` |
| `tests/test_headless_operations.py`, `test_cops_mcp.py`, `test_operation_runs.py`, `test_operation_delegation.py`, `test_operation_inventory.py`, `test_headless_distribution.py`, `tests/step_defs/test_headless_agent_interface.py` | Port behavioral assertions to public interfaces and merged storage; keep original acceptance equivalence | PR 1/2/3 | `make check-headless PYTHON=.venv/bin/python` | `0045a67` |
| `tests/test_local_push_gate.py` | Retain the exact-push and draft-review enforcement tests while adding the new headless prerequisite in PR 3 | PR 3 | `.venv/bin/python -m pytest -q tests/test_local_push_gate.py` | `0045a67` |
| `pyproject.toml` optional MCP SDK and `requirements-mcp.txt` | Exclude duplicate SDK dependency; standard-library stdio transport remains the supported path | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools_mcp.py` | `0be5b8a` |

## Reproducing the checks

Use the repository test dependencies in a Python 3.14 virtual environment.
Run the twelve scenario commands above, then `make check-headless PYTHON=.venv/bin/python`.
The metadata check verifies the generated files against the current package graph.
The standalone scenario runs SOC and assessment operations outside the checkout.
The separate foreign-directory wheel test installs the distribution and exercises
the exported bundle across CLI and MCP restarts.

Run `make check-offline-wheel PYTHON=.venv/bin/python` and the installed-wheel
restart checks separately from the fast headless target. Run `make check
PYTHON=.venv/bin/python` on the delivery revision. The linked issue records
the revision, hosted results and any platform or review limits. Local evidence
does not qualify live providers, establish publisher identity or authorize a release.
