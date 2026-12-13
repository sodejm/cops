# Issue #334: draft #370 reconciliation matrix

Planning baseline: `origin/main` at `35b8c767`; draft head: `223c715` (refresh before final closure). This matrix records the required replacement, not a completion claim. `Pending` means no verified merge SHA yet. The final matrix will replace each pending cell with the corresponding main merge SHA and exact passing test.

## Draft operation declarations

| Draft operation ID | Replacement in merged architecture | PR | Executable acceptance test | Main merge SHA |
| --- | --- | --- | --- | --- |
| `cops.assess.application_security` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.assess.foundry_security` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.assess.compliance_evidence` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.assess.forensic_evidence` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.assess.malware_static` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.assess.cloud_configuration` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.assess.supply_chain` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.assess.credential_history` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.assess.network_segmentation` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.assess.transport_identity` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.soc.validate` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.soc.next` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.soc.handoff` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.soc.import` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.soc.revise` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.soc.report` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.work.request` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.work.note` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.work.escalate` | `cops/headless_operations.py` + `cops/operations_cli.py` + `cops/operations_mcp.py` | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops.run.create` | `cops/orchestration_store.py` + `cops/headless_operations.py` + shared adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_run_ops.py tests/test_headless_delegation_ops.py` | Pending |
| `cops.run.status` | `cops/orchestration_store.py` + `cops/headless_operations.py` + shared adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_run_ops.py tests/test_headless_delegation_ops.py` | Pending |
| `cops.run.resume` | `cops/orchestration_store.py` + `cops/headless_operations.py` + shared adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_run_ops.py tests/test_headless_delegation_ops.py` | Pending |
| `cops.run.cancel` | `cops/orchestration_store.py` + `cops/headless_operations.py` + shared adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_run_ops.py tests/test_headless_delegation_ops.py` | Pending |
| `cops.run.recover` | `cops/orchestration_store.py` + `cops/headless_operations.py` + shared adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_run_ops.py tests/test_headless_delegation_ops.py` | Pending |
| `cops.delegate.prepare` | `cops/orchestration_store.py` + `cops/headless_operations.py` + shared adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_run_ops.py tests/test_headless_delegation_ops.py` | Pending |
| `cops.delegate.accept` | `cops/orchestration_store.py` + `cops/headless_operations.py` + shared adapters | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_run_ops.py tests/test_headless_delegation_ops.py` | Pending |
| `cops.features.list` | `cops/headless_inventory.py` + `cops/headless_operations.py` + shared adapters | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py tests/test_headless_distribution.py` | Pending |
| `cops.features.info` | `cops/headless_inventory.py` + `cops/headless_operations.py` + shared adapters | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py tests/test_headless_distribution.py` | Pending |

## Twelve draft session-plan acceptance scenarios

| # | Draft scenario and original test | Replacement | PR | Executable acceptance test | Main merge SHA |
| --- | --- | --- | --- | --- | --- |
| 1 | `tests/test_headless_operations.py::test_cli_equivalence_and_redacted_errors` | Shared tools CLI/service and stdio MCP | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| 2 | `tests/test_operation_runs.py::test_cli_restart_uses_installation_owned_configuration` | Shared RunStore extension and tools service | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_run_ops.py` | Pending |
| 3 | `tests/test_operation_runs.py::test_legacy_worker_run_cannot_be_read_or_advanced` | Shared RunStore extension and tools service | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_run_ops.py` | Pending |
| 4 | `tests/test_operation_runs.py::test_configuration_rejects_legacy_dispatch_settings_before_creating_state` | Shared RunStore extension and tools service | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_run_ops.py` | Pending |
| 5 | `tests/test_operation_delegation.py::test_operation_substitution_and_fake_authority_rejected` | Specialist resolver and one-use delegation | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_delegation_ops.py` | Pending |
| 6 | `tests/test_headless_distribution.py::test_metadata_covers_all_catalog_packages_without_completion_claims` | Catalog generator, export and installed wheel | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_distribution.py` | Pending |
| 7 | `tests/test_headless_distribution.py::test_bundle_runs_real_soc_and_assessment_outside_repository` | Catalog generator, export and installed wheel | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_distribution.py` | Pending |
| 8 | `tests/test_cops_mcp.py::test_optional_sdk_is_not_needed_for_discovery` | Existing standard-library stdio MCP | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools_mcp.py` | Pending |
| 9 | `tests/step_defs/test_headless_agent_interface.py::test_worker_operations_are_unavailable` | No retired worker dispatch | PR 3 | `.venv/bin/python -m pytest -q tests/step_defs/test_headless_agent_interface.py` | Pending |
| 10 | `tests/test_copilot_entry.py::CopilotTests::test_one_chat_request` | Existing Copilot Detection Quality regression | PR 3 | `.venv/bin/python -m pytest -q tests/test_copilot_entry.py` | Pending |
| 11 | `tests/test_copilot_entry.py::CopilotTests::test_interrupted_chat_resumes` | Existing Copilot Detection Quality regression | PR 3 | `.venv/bin/python -m pytest -q tests/test_copilot_entry.py` | Pending |
| 12 | `tests/test_local_push_gate.py::PolicyTests::test_draft_review_workflow_blocks_until_ready_and_all_jobs_pass` | Required aggregate CI gate | PR 3 | `.venv/bin/python -m pytest -q tests/test_local_push_gate.py` | Pending |

## Substantive draft components

The draft introduced a parallel `cops/operations/` package and MCP server. The replacement locations below preserve the merged service, RunStore and transport. Paths are draft paths; rows group only files sharing one disposition. Each row has a runnable acceptance command, to be refined as implementation lands.

| Draft component | Disposition and replacement | PR | Executable acceptance test | Main merge SHA |
| --- | --- | --- | --- | --- |
| `cops/operations/catalog.py`, `contracts.py`, `service.py`, `exploration.py`, `cli.py`, `__init__.py`, `__main__.py` | Adapt closed schemas, 19 stateless handlers and task-only exploration into `cops/headless_operations.py` and existing CLI/MCP adapters | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py` | Pending |
| `cops/_filesystem.py`, `cops/execution/filesystem.py` | Preserve merged `cops/evidence/filesystem.py` for no-symlink directory identity. Extend its existing interface only if PR 2 durable-run acceptance demonstrates a needed capability; do not move the helper into a parallel package. | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_run_ops.py tests/test_offline_research.py` | Pending |
| `cops/operations/runtime.py`, `runs.py` | Replace parallel lifecycle with bounded, private `cops/orchestration_store.py` extension | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_run_ops.py` | Pending |
| `cops/operations/delegation.py` | Reimplement against merged specialist resolver and integrity checks | PR 2 | `.venv/bin/python -m pytest -q tests/test_headless_delegation_ops.py` | Pending |
| `cops/operations/inventory.py`, `metadata.py`, `bundle.py` | Regenerate reviewed feature mappings and export via merged packaging graph | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py tests/test_headless_distribution.py` | Pending |
| `cops/mcp/server.py`, `__init__.py`, `__main__.py` | Replace duplicate server with existing `cops/operations_mcp.py` stdio transport | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools_mcp.py` | Pending |
| `cops/cli.py` | Add the `tools` route through the existing CLI parser while preserving `operations`, `triad`, Copilot and installed-console behavior | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_tools_mcp.py tests/test_operations_headless.py tests/test_copilot_entry.py` | Pending |
| `catalog/operations.json`; `catalog/schemas/operation-request.schema.json`, `catalog/schemas/operation-result.schema.json`, `catalog/schemas/operation-run.schema.json`, `catalog/schemas/operation.schema.json` | Regenerate versioned declaration and request/result schemas from reviewed registry | PR 1/3 | `.venv/bin/python -m pytest -q tests/test_headless_tools.py tests/test_headless_inventory.py` | Pending |
| `catalog/features.json`; 25 `org.cops/operations.json` plugin manifests | Regenerate mapped features and per-package metadata only after behavioral verification | PR 3 | `.venv/bin/python -m pytest -q tests/test_headless_inventory.py` | Pending |
| `scripts/check_headless_operations.py`, `scripts/agent/check.py`, `Makefile` | Conformance, catalog freshness and package checks through existing check targets | PR 3 | `make check-headless PYTHON=.venv/bin/python` | Pending |
| `.github/workflows/repository-contract.yml` | Add headless prerequisite to required validate aggregate without weakening existing jobs | PR 3 | `.venv/bin/python -m pytest -q tests/test_local_push_gate.py` | Pending |
| `docs/HEADLESS_AGENT_WORKFLOWS.md`, `docs/SECURITY_MODEL.md`, `docs/THREAT_MODEL.md`, `specs/headless-agent-interface.spec.md`, `specs/features/headless_agent_interface.feature`, `docs/session-plans/headless-offline-entry.json` | Update operator, security, threat, spec, feature and handoff docs for merged implementation | PR 1/2/3 | `make check-docs validate-contract PYTHON=.venv/bin/python` | Pending |
| `.specify/project-context.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `README.md` | Reconcile project context, architecture, change history, contributor gate and user instructions with implemented stages; preserve existing contracts and avoid release claims | PR 1/2/3 | `make check-docs validate-contract PYTHON=.venv/bin/python` | Pending |
| `tests/test_headless_operations.py`, `test_cops_mcp.py`, `test_operation_runs.py`, `test_operation_delegation.py`, `test_operation_inventory.py`, `test_headless_distribution.py`, `tests/step_defs/test_headless_agent_interface.py` | Port behavioral assertions to public interfaces and merged storage; keep original acceptance equivalence | PR 1/2/3 | `make check-headless PYTHON=.venv/bin/python` | Pending |
| `tests/test_local_push_gate.py` | Retain the exact-push and draft-review enforcement tests while adding the new headless prerequisite in PR 3 | PR 3 | `.venv/bin/python -m pytest -q tests/test_local_push_gate.py` | Pending |
| `pyproject.toml` optional MCP SDK and `requirements-mcp.txt` if present | Exclude duplicate SDK dependency; standard-library stdio transport remains the supported path | PR 1 | `.venv/bin/python -m pytest -q tests/test_headless_tools_mcp.py` | Pending |

Draft-only agent skills and vendor adapter churn outside these offline components require a fresh final diff review. They do not confer operation behavior or execution authority and are not implicitly adopted. Review every changed draft file before #370 closure.
