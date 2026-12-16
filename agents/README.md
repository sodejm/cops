# COPS specialist profiles

The 27 stable specialist IDs route requests for offline security review. Use
`python3 -m cops route "Review this Sentinel query"` to get a recommendation,
then open the matching charter under `agents/profiles/`. Each charter describes
its purpose, when it fits, inputs for discussion and analysis, workflow,
handoffs, evidence limits, and examples. The examples match `agents/registry.json`.

The `tools` list gives local command entry points. Check `--help` for accepted
inputs and run repository-relative scripts from the repository root.
`python3 -m cops assess malware_static`, for example, takes a local artifact
envelope and an assessment timestamp. The `cops run` and `cops demo` commands
listed in these profiles run bundled fixtures. Report fixture observations
with their coverage limits and review user-supplied evidence separately.

The registry is `agents/registry.json`; the matching Markdown contracts are under `agents/profiles/`. Fixture success and synthetic evidence do not establish production coverage or live validation.

Scoping, clarification, and drafting can start before the user supplies evidence
needed for validation. Critical profiles include independent skeptic and
evidence review in their proposed Triad. Routing and handoff receipts record
those decisions. Active execution, worker dispatch, and laboratory operations
are retired. See the [specialist guide](../docs/specialist-agents.md) for review
roles and [skill bindings](../docs/SKILLS.md#specialist-workflow-bindings) for
the local assessment commands.
