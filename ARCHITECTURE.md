# System Architecture of COPS

This document describes the architecture of **COPS — Cyber Operations Playbook Suite**.

At its core, COPS solves a fundamental challenge in modern AI-assisted engineering: **How do we build production-grade, defensive cybersecurity tools that work seamlessly across multiple AI assistants without duplicating code or creating vendor lock-in?**

To answer this, COPS uses a **catalog-driven, offline-first architecture** where each security capability is completely self-contained, and configuration files for specific hosts (like GitHub Copilot, Claude Code, and Codex) are automatically generated from a single canonical registry.

```mermaid
flowchart TD
    subgraph MasterCatalog["1. Master Catalog (Single Source of Truth)"]
        A["catalog/plugins.json<br/>(Tool Registry & Metadata)"]
        B["catalog/categories.json<br/>(Cybersecurity Taxonomy)"]
    end

    subgraph Engine["2. COPS Engine (python3 -m cops)"]
        E1["Validates Schemas & Timestamps"]
        E2["Generates Host Marketplaces Without Drift"]
        E3["Runs Safe Offline Demos & Tests"]
    end

    subgraph HostMarketplaces["3. Host AI Marketplaces"]
        G1[".github/plugin/marketplace.json<br/>(GitHub Copilot)"]
        G2[".claude-plugin/marketplace.json<br/>(Claude Code)"]
        G3[".agents/plugins/marketplace.json<br/>(Codex / ChatGPT)"]
    end

    subgraph Plugins["4. Self-Contained Security Packages"]
        P1["plugins/logging-telemetry/security-logging-advisor"]
        P2["plugins/detection-hunting/soc-investigation-workbench"]
        P3["plugins/detection-hunting/sentinel-hunt-workbench"]
        P4["plugins/detection-hunting/attack-path-workbench"]
        P5["plugins/offensive-security/attack-surface-planner"]
    end

    MasterCatalog --> Engine
    Engine --> HostMarketplaces
    Engine -.-> Plugins
```

---

## The Five Core Architectural Pillars

### 1. The Master Catalog (`catalog/`)
Instead of each AI assistant maintaining its own separate list of plugins, COPS maintains **one canonical inventory**:
- **`catalog/plugins.json`**: Records every plugin's unique ID, display name, semantic version, primary category, and feature tags.
- **`catalog/categories.json`**: Defines our stable cybersecurity taxonomy (`logging-telemetry`, `detection-hunting`, `offensive-security`). Every package is assigned exactly one primary category to keep the repository well-organized as it grows.
- **`catalog/schemas/`**: Strict JSON schemas defining what a valid package, finding, or evidence record looks like.

### 2. The Universal Host Adapter Engine (`cops`)
Different AI assistants expect different directory structures and configuration keys:
- **GitHub Copilot** uses `.github/plugin/marketplace.json` and root `plugin.json` files conforming to the Agent Plugins standard.
- **Claude Code** expects `.claude-plugin/marketplace.json` and `.claude-plugin/plugin.json`.
- **Codex / ChatGPT** requires `.agents/plugins/marketplace.json` and `.codex-plugin/plugin.json` with declared interface capabilities.

Rather than hand-editing three different files every time a plugin changes, `python3 -m cops generate` reads the master catalog and **automatically builds all three marketplace indexes**. Our CI test suites verify that generated files never drift out of sync with the master catalog.

The same command reads `agents/profiles/cops-orchestrator.agent.md` and
`agents/registry.json` to generate host-native operator agents at
`.github/agents/cops.agent.md`, `.claude/agents/cops-orchestrator.md`,
`.codex/agents/cops-orchestrator.toml`, and
`.cursor/agents/cops-orchestrator.md`. It also projects the registered
specialists as hidden, tool-free Copilot agents. The public `generate --check`
command verifies both marketplaces and agents without writing. The agent
projections express handoff guidance; actual tool availability and authorization
remain with each host and the COPS runtime.

### 3. Self-Contained Packages (`plugins/<category>/<plugin-id>`)
Every security tool in COPS is completely modular and lives in its own dedicated directory:
- **Zero Third-Party Runtime Dependencies**: Core plugin scripts run using only the standard Python library (`json`, `re`, `pathlib`, `urllib`).
- **Complete Package Boundary**: Each package owns its skills, scripts, test cases, and practitioner playbooks. A developer can inspect or test one package without needing to understand the rest of the repository.
- **Built-in Safe Demos**: Every package declares a safe demonstration command that executes with synthetic data in a matter of seconds.

### 4. Deterministic Verification & Evidence Boundaries
Security tools require trust. We separate what is verified locally from what remains unverified in a live environment:
- **Local Validation (`validated`)**: The package's scripts parse, schemas pass validation, and deterministic tests catch known attack simulations.
- **Live Integration (`unverified`)**: The package has not been granted live cloud credentials, and no external tenant API was called.
This separation ensures operators know exactly what has been proven locally versus what requires staging validation in a live cloud tenant.

### 5. Script-First Determinism & Token Efficiency
COPS follows a strict separation of responsibility: **scripts do the heavy data processing; agents do the cognitive reasoning**.

When analyzing high-volume security artifacts—such as raw audit logs, entitlement graphs, repository trees, or multi-file Git diffs—we never stream raw payloads directly into an LLM context window. Instead, self-contained Python modules parse schemas, compute cryptographic hashes, evaluate constraints, and filter noise on the local workstation CPU.

The AI agent interacts with tools through structured command-line interfaces and receives compact, high-signal summaries (Markdown tables, diagnostic flags, and pruned JSON reports). This pattern delivers:
- **100% Deterministic Execution**: Mathematical evaluations, schema validation, and graph traversals are reproducible and free from probabilistic hallucinations.
- **Dramatic Token Reduction**: Offloading bulk parsing preserves the agent's context window, slashes token usage by 90%+, and avoids context truncation on large datasets.
- **Local Privacy & Secret Scrubbing**: Credentials, tokens, and sensitive customer data are scrubbed locally before any summary is passed to a model provider.
- **Headless CI/CD Portability**: Security checks remain fully testable and runnable via standard CLI tools in automated environments without requiring an active LLM connection.

---

## Package Responsibilities at a Glance

1. **Security Logging Advisor** (`logging-telemetry`): Inspects local repositories to identify missing audit events, flags sensitive variable leakage, and verifies CVE call-path reachability.
2. **SOC Investigation Workbench** (`detection-hunting`): Models competing hypotheses and inquiry dependency graphs to guide analysts through complex alert triage without confirmation bias.
3. **Sentinel Hunt Workbench** (`detection-hunting`): Develops, adapts, and stress-tests 12 defensive threat-hunting workflows across Microsoft Sentinel, Defender XDR, and Data Lake.
4. **Attack Path Workbench** (`detection-hunting`): Evaluates multi-hop identity and permission graphs from local cloud exports to identify critical lateral movement choke points.
5. **Attack Surface Planner** (`offensive-security`): Translates human-signed rules-of-engagement scopes and local exports into passive, bounded review plans.

---

## Stateless supplied-data operations

The `cops tools` interface projects one immutable registry through both the CLI
and a local newline-delimited JSON-RPC stdio MCP server. The registry contains
19 operations: ten artifact assessments, six SOC case transformations, and
three work-request helpers. A request passes through the operation's closed
JSON Schema and shared resource limits before it reaches an existing assessment
adapter, the pure SOC case engine, or a work-request normalizer. Every path
returns the same bounded `cops.operation-result/v1` envelope.

Discovery is inert: listing or describing an operation does not initialize an
engine, inspect supplied data, or create state. Declarations record
`network=false`, `durable_writes=false`, and `executes_samples=false`, and their
authorization boundary is supplied-data processing with no execution authority.
The stdio adapter opens no listener and adds no separate operation registry or
business logic. Unknown fields, host-path control or output-destination
parameters, non-finite numbers, duplicate JSON keys, excessive nesting, and
oversized requests fail before operation code runs. Artifact `source_ref`
values remain untrusted provenance metadata and are never opened by this layer.

Declaration `skill_references` are source-provenance labels for repository or
package material that informed the operation. They are not runtime locators,
are not opened during discovery or invocation, and referenced paths may be
absent from an installed wheel. Installed behavior depends on the packaged
operation implementation and schemas, not on reading those labels as files.

This stateless layer has no run identity, durable recovery, delegation
acceptance, or remote transport. The durable lifecycle layer below composes
these direct operations without changing their schemas or pure supplied-data
behavior. The generated inventory layer later in this section describes these
operations and package features without executing them.

## Durable supplied-data lifecycle

Seven additional declarations in the immutable `cops tools` registry provide
local durability: `cops.run.create`, `cops.run.status`, `cops.run.resume`,
`cops.run.cancel`, `cops.run.recover`, `cops.delegate.prepare`, and
`cops.delegate.accept`. The CLI and newline-delimited stdio MCP remain thin
adapters over the same service. There is no network listener or alternate
registry.

`run.create` binds and queues one closed PR1 request; `run.resume` claims and
executes that preserved request through its existing stateless handler. Status,
cancellation and bounded recovery read or transition the same verified record
across processes. A single RunStore event model provides atomic content-bound
payloads, process-safe claims, terminal cancellation fencing, and restart
recovery. Offline and delegation requests consume the same 64 active-or-pending
slots per authenticated checkout as public Detection Quality, Security Logging,
and Triad. See [shared lifecycle capacity](docs/MCP.md#shared-lifecycle-capacity).
Callers provide a run ID to status, resume, cancel, or recover. The host selects
the state path.

Creation also binds a bounded runtime snapshot of installed `cops` Python
sources and the implementation-selected packaged or declared runtime asset
roots. Every later lifecycle action recomputes the snapshot, and drift fails
closed before the preserved handler runs. This digest is an integrity input,
not complete environment attestation: the interpreter, standard library,
operating system, and undeclared resources remain outside the snapshot.

The event-history ceiling reserves recovery and terminal capacity instead of
allowing a claim to strand a run. At the boundary, a queued version 1021 run can
be claimed at 1022, recovered after a worker crash at 1023, and cancelled at
the terminal version 1024. The recovered version 1023 run is intentionally not
resumable because another claim could consume the final terminal slot.

The host supplies an owner-only `cops.operation-runtime/v1` configuration with
an absolute private state directory. Unsafe permissions, symlinked storage,
legacy dispatch settings, incompatible records and payload tampering fail
closed. These controls are local same-user integrity boundaries, not a remote
or multi-user service.

Delegation stores task and optional recipient, operation and scope labels, then
accepts one exactly bound peer response as untrusted evidence. The first valid
acceptance is the only successful transition; identical or changed redelivery,
concurrent losers, substitution, and fake authority are rejected without
altering the stored receipt. The labels are not authenticated identities, the
implementation provides no peer transport, and every delegation state keeps
`execution_authorized=false`. This generic one-use contract is separate from
the PR #394 Detection Quality specialist-return receipt, whose exact return
redelivery is operation-specifically idempotent.

## Generated feature inventory and standalone distribution

Two inert declarations, `cops.features.list` and `cops.features.info`, complete
the 28-operation registry. They query a persisted, generated inventory rather
than scanning plugin code at runtime. The reviewed snapshot contains 278 rows
across 23 package manifests and uses only `implemented`,
`externally_delegated`, `blocked_by_prerequisite`, and `unsupported` states.
One dynamic CLI declaration remains explicit and unsupported, so every response
reports `package_feature_complete=false`; missing or dynamic behavior is never
converted into a completeness claim. Both operations also report
`execution_authorized=false`.

The generator is the single source for `catalog/features.json`,
`catalog/operations.json`, four operation schemas, and the 23 plugin
`org.cops/operations.json` manifests. Generated ordering and digests make stale
or manually divergent metadata detectable without making the metadata an
authority or execution surface.

`python -m cops.headless_export --output ABSOLUTE_NEW_DIRECTORY` copies the
reviewed packaged runtime graph into a standalone bundle containing
`bundle-manifest.json`, `cops_headless.py`, and the exact `cops/**` runtime
contents. The destination must be new, absolute, outside source and package
roots, and have a safe existing parent. The launcher verifies a closed, sorted
inventory of safe regular files, modes, sizes, and SHA-256 digests before any
COPS import; both `--verify` and normal CLI or stdio MCP launch paths use that
pre-import gate. Unexpected files, links, unsafe paths, or content and metadata
drift fail closed.

The manifest explicitly records `authenticity=false`. Co-located hashes prove
only self-consistency against the co-located manifest and detect post-export
change; they do not establish who produced the bundle, which revision it came
from, or whether its source was trusted. The exported interface remains local,
offline, operator-only, and without execution authority. No live-provider,
native-host, remote-peer, multi-user isolation, source-authenticity, or
independent human review claim follows from inventory, lifecycle, or export
acceptance.

The host-assessment Windows collector queries local service DACLs with
`READ_CONTROL`, a 64 KiB descriptor limit and a 256-ACE analysis limit. It reports
broad configuration-mutation grants and broad-owner implicit `WRITE_DAC` separately
from token effective access. Owner and DACL evidence are queried together;
`OWNER RIGHTS` ACEs suppress implicit owner rights. The collector
leaves unsupported or ambiguous descriptors unassessed. Service mutation APIs
are confined to the disposable acceptance fixture, which owns its randomly named,
stopped services and verifies deletion after success and failure. Status-query
failures cannot skip deletion or absence verification; original and cleanup
errors are retained together. The wider
Windows privilege-boundary capability remains partial.

## Shared Evidence SDK (`cops.evidence`, `cops.connectors`)

For tools that need to collect or store evidence from cloud APIs (such as Azure Resource Graph or Microsoft Graph), the repository includes an opt-in **Evidence SDK**:
- **Tamper-Evident Envelopes**: Evidence items are wrapped with SHA-256 content hashes, collection timestamps, and query fingerprints.
- **Bounded Connectors**: Built-in limits on maximum response size, pagination limits, and request timeouts prevent runaway API costs or memory exhaustion.
- **Transaction Checkpoints**: Supports resumable state and interruption recovery during long-running collection jobs.

See the **[Shared Evidence SDK Guide](docs/EVIDENCE_SDK.md)** for detailed implementation examples.

---

## Specialist Agent Profiles & Dynamic Routing (`cops.routing`, `agents/`)

COPS centralizes **27 specialist cybersecurity agent profiles** in `agents/` and provides a deterministic, zero-token routing engine:
- **Centralized Profiles Inventory**: `agents/registry.json` and `agents/profiles/*.agent.md` govern callable personas across offensive security, defensive detection, incident response, digital forensics, cloud identity, and compliance.
- **Dynamic Selection Engine (`cops.routing`)**: Fast local Python classifier that maps natural language requests and artifact types to the most qualified specialist profile and recommended skills without model hallucinations.
- **Model Advisor (`cops.routing.model_advisor`)**: Opt-in offline task classification and model/effort ranking against a bounded, fresh operator-supplied catalog. Exact availability, access, capabilities, tier, and supported efforts determine eligibility. Output is advisory and cannot change host settings or authorize execution. The workbench plugin ships the skill and guide; commands require the separate COPS checkout runtime. See [model routing](docs/model-effort-routing.md).
- **Triad Orchestration Topology**: For critical tasks (e.g. penetration testing, adversary emulation, active containment, or privilege escalation audits), the engine automatically assembles a three-agent team:
  1. *Primary Specialist*: Conducts the core assessment or planning.
  2. *Domain Skeptic*: Challenges assumptions, identifies benign alternatives, and stress-tests transition constraints.
  3. *Evidence Auditor*: Verifies cryptographically signed authorization receipts and validates SHA-256 evidence envelopes.
- **Interactive Authorization Gate (`cops.authorization`)**: High-consequence profiles enforce mandatory operator authorization, supporting interactive terminal approval and pre-signed cryptographic receipts while failing closed in non-interactive environments.

---

## Detection Quality request coordinator

The [offline fixture coordinator](docs/detection-quality-pilot.md) binds a complete request to a registered specialist and skill, verifies each packaged suite and persists its accepted report in a local transaction. Copilot and the CLI use the same registry-backed selection and evaluator. The local `cops/request` MCP tool first returns an opaque run ID after creating the checkpoint. Copilot immediately continues with that ID, so the conversation already holds the recovery reference when evaluation starts. On resume the coordinator revalidates each accepted suite before returning its report.

## Lab-engine retirement

The offline skill pack uses local files and bundled fixtures. The [retirement record](docs/decisions/0002-lab-engine-retirement.md) covers the worker, provider and laboratory interfaces and the verified recovery source.

## Contributor & Quality Assurance Spine

The repository maintains strict quality guardrails:
- **`AGENTS.md`**: Canonical instructions for contributors and automated agents.
- **`Makefile` & `scripts/agent/check.py`**: Runs pre-commit validation, including syntax checks, contract verification, adapter synchronization, and pytest-bdd scenarios.
- **`make check`**: The universal gate that must pass before any change is merged.
- **Catalog playback acceptance**: The portable operator scenario reads the
  canonical plugin catalog and runs every manifest-backed demo through `cops demo`
  twice, then runs exported playbacks with an isolated copy of `cops/` and
  `catalog/`. Package runners verify domain results and failure cases; the shared
  runner checks public entry points and exported runtime completeness. Documentation validation requires each
  README to link its runnable playbook and checks local documentation links.
  See [Runnable Plugin Workflows](docs/plugin-playbacks.md).

To get started with development, explore the **[Contributing Guide](CONTRIBUTING.md)** and **[Repository Layout](docs/REPOSITORY_LAYOUT.md)**.

## Local execution cost accounting

The [plugin-run-cost skill](.agents/skills/plugin-run-cost/SKILL.md) layers explicit
run membership, dated request pricing, bounded input profiles and employee/tool
economics over the existing session-usage-audit parser. This is contributor tooling,
not a distributed product package or telemetry service. The adapter exports only
normalized request metadata on opt-in; ledgers stay outside Git. See its
[accounting contract](.agents/skills/plugin-run-cost/references/accounting.md) for
privacy, missing evidence, pricing expiry and forecast limitations.

## Raw forensic file boundary

The registered `raw-forensic-image/v1` adapter streams supplied disk/memory copies
into `cops.forensic-import/v1` integrity results. Shared descriptor-relative helpers
in `cops/evidence/files.py` also protect disposable acquisition. Manifest and
image reads reject symlink ancestors, special files, identity replacement, and
budget overruns. Metadata is validated separately from bytes; output distinguishes
verified integrity from unperformed analysis and caller-asserted authority.
See [the contract](specs/forensic-import.spec.md).

## CVE component evidence

The integrated workflow shares `cops.workflows.cve_evidence` across offline
playback and actual service observations. Exact component identities connect the
pinned advisory, complete inventory, invocation records and compensating controls.
The source laboratory records calls at the query boundary; missing provenance
cannot establish reachability. See [integrated workflows](docs/INTEGRATED_WORKFLOWS.md).

## Consent identity binding

`cops.workflows.consent_evidence` supplies the same bounded assessment to offline
and active workflows. Complete, in-window exports bind tenant and grant identity
through service-principal object IDs to sign-in application IDs. The resulting
target and evidence references enter the existing ActionPlan configuration and
prior-output digests. The synthetic identity service validates the exact tuple
before changing grant state; token-to-grant bindings separate unrelated access.

## Exposure endpoint binding

`cops.workflows.exposure_evidence` correlates exact scheme, host, port and route
identities across DNS, connection and authentication observations. Timestamped
references and explicit completeness constrain negative results. The service lab
uses the same assessor after a fixed, non-forwarding loopback DNS exchange and
actual HTTP requests. Endpoint, resolver port, profiles and prior observations
bind existing ActionPlans; validation failure stops later stages and runs cleanup.

## Report export conformance

Runtime exporters validate assessment semantics and GitHub's SARIF subset before
rendering. The portable test gate additionally validates vulnerable, corrected
and inconclusive exports against the bundled official SARIF 2.1.0 schema. Its
original bytes are hash-pinned, all references must be local, and retrieval is
disabled. Development validation does not add a parser dependency to the runtime
exporter or authenticate source evidence. See [report exports](docs/REPORT_EXPORTS.md).
