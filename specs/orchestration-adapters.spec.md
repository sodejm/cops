# Unified COPS orchestration adapters

Issue: [#385](https://github.com/sodejm/cops/issues/385). This specification covers generated project agent files. It does not add a runtime dispatcher, transport, permission, or model policy.

## Source and identity

`agents/profiles/cops-orchestrator.agent.md` is the sole source of shared operator instructions. It is outside `agents/registry.json`, whose 27 specialist IDs and contract files remain unchanged. Every generated operator agent has the exact name `cops-orchestrator`. The Copilot filename remains `.github/agents/cops.agent.md`; its name changes from `COPS` to `cops-orchestrator` without creating a second Copilot entry. Cursor may discover `.claude/agents`; the matching names in both directories represent one logical agent, with Cursor's native file taking precedence.

The shared instructions preserve the current five-tool Copilot workflow: discover offline skills and flows, run an explicit skill or flow synchronously, and use `cops/request` for the existing conversational review. An accepted `cops/request` result supplies the run ID before evaluation and is immediately continued in the same turn. Resume uses the returned ID; ambiguity calls for clarification, and stateless or interrupted synchronous calls must not receive fabricated IDs. Reports distinguish synthetic fixture evidence from live host behavior and state unavailable MCP tools truthfully.

## Host projections and authority

The generator writes Copilot, Claude Code, Codex, and Cursor project agents in their supported formats. Copilot retains exactly `cops/request`, `cops/cops.list_skills`, `cops/cops.run_skill`, `cops/cops.run_flow`, and `cops/cops.resume` as its tool allowlist. Its 27 specialist projections have registry IDs, `user-invocable: false`, and an empty tool allowlist. They describe bounded handoffs to the canonical contracts and grant no execution capabilities. Host-native specialist dispatch is claimed only where the host actually exposes it. The other three hosts expose only the operator agent; specialist selection remains registry-backed and execution remains in the existing runtime. Codex's agent does not set a model, reasoning effort, sandbox, or permission override and therefore inherits the authorized session configuration. Squad adapters and MCP registration stay independently managed.

## Generation contract

`python -m cops generate` generates the orchestration adapters alongside marketplace indexes. `--check` compares bytes and reports missing, modified, and obsolete managed outputs without changing any file. Repeated generation is byte-identical, uses LF line endings and stable registry ordering, and marks every generated file as COPS-owned. Regeneration removes only obsolete files carrying that marker. Unrelated host configuration remains untouched. The existing `generate_marketplaces` library remains callable without orchestrator fixtures.

Before writing, validate the canonical frontmatter and body, registry structure, unique safe specialist IDs, each contract path and identity, output destinations, and every path component against symlink escape. Invalid input fails before any mutation. The fixed migration of the preexisting unmarked `.github/agents/cops.agent.md` is allowed; arbitrary unmarked files at other expected destinations are conflicts. Source content never widens the fixed tool allowlist or derives runtime permissions.

## Acceptance boundaries

Named unit and BDD cases exercise all four projections, 27 resolved contracts, deterministic reruns, read-only drift checks, malformed and unsafe input preflight, existing marketplace and Squad coexistence, the synthetic Sentinel and Splunk 15-of-18 review with three gaps, and truthful resume and tool limitations. Static format validation is not native client execution. Disposable native discovery and transport evidence must be reported separately from model execution.
