---
layout: documentation
title: "COPS — Cyber Operations Playbook Suite"
description: "Explore 23 local security packages, preview a specialist recommendation and check what has been verified in the draft release."
---

<div class="cops-hero">
  <img src="assets/cops-logo.png" alt="COPS — Cyber Operations Playbook Suite" width="180">
  <h1 class="cops-hero-title">COPS</h1>
  <p class="cops-hero-tagline">
    A source-available catalog of 23 defensive cybersecurity plugins, 27 specialist agent profiles, and offline verification tools for AI coding assistants.
  </p>
  <div class="cops-cta-row">
    <a href="getting-started.html" class="cops-btn cops-btn-primary">5-Minute Quickstart</a>
    <a href="plugin-guide.html" class="cops-btn cops-btn-secondary">Explore 23 Plugins</a>
    <a href="plugin-verification.html" class="cops-btn cops-btn-secondary">Verify a Plugin</a>
    <a href="specialist-agents.html" class="cops-btn cops-btn-secondary">27 Specialist Agents</a>
    <a href="https://github.com/sodejm/cops" class="cops-btn cops-btn-secondary">GitHub Repository</a>
  </div>
</div>

**v0.1.0 is in draft.** All three workbenches remain beta.
[Review offline results and remaining checks](verification/v0.1.0.md).
One local model omitted seven detection cases and made an unsupported
claim about case integrity. Compare any assistant summary with the
saved report.

## Why COPS?

Start with a local question or a bundled example. You can inspect the
catalog and try a demonstration with Python alone. For the first working
build, [check the qualification record](verification/v0.1.0.md) before
choosing a package or an assistant.

- **Offline tools** run calculations and validate supplied records locally. Each package documents the kinds of evidence it accepts and what its results can establish.
- **Assistant integrations** share one [catalog](https://github.com/sodejm/cops/blob/main/catalog/plugins.json). [Generated layouts](PORTABILITY.md) are available for multiple hosts. Discovery and execution depend on the assistant, platform and version.
- **27 specialist profiles** describe reviewers. A routing preview can recommend one or ask for clarification. It cannot start an agent or authorize a task.
- **Readiness labels** distinguish planned capabilities from imports of supplied evidence. The schema also retains `laboratory` and `live-validated` for historical records.

---

## 5-Minute Quickstart

Run these standard Python commands in your terminal to explore the catalog:

```bash
# 1. Clone the repository
git clone https://github.com/sodejm/cops.git
cd cops

# 2. Check local environment health and catalog synchronization
python3 -m cops doctor

# 3. List all 23 plugins and their validation status
python3 -m cops list

# 4. Preview a specialist recommendation or a clarification question
python3 -m cops route "Optimize Sentinel KQL query for high-volume sign-in events"

# 5. Run a safe, offline demonstration with synthetic data
python3 -m cops demo sentinel-hunt-workbench

# 6. Run the plugin's deterministic verification suite
python3 -m cops check sentinel-hunt-workbench
```

For a local sign-in brief, pass a redacted export to `cops ask` with
`--entra-export` and save the case in a new directory with `--output`.

Read the full [Getting Started Guide](getting-started.md) for detailed step-by-step instructions.

---

## Cybersecurity Capability Domains

COPS organizes 23 dedicated security plugins across seven cybersecurity disciplines:

<div class="cops-grid">
  <div class="cops-card">
    <h3>📡 Logging &amp; Telemetry</h3>
    <p>Audit codebases for security logging gaps, flag sensitive data leaks, and verify end-to-end pipeline routes from Cribl to Splunk and Sentinel.</p>
    <p><strong>Plugins:</strong></p>
    <ul>
      <li><a href="plugin-guide.html#security-logging-advisor">Security Logging Advisor</a> <span class="badge badge-stable">Stable</span></li>
      <li><a href="plugin-guide.html#telemetry-proof-pack">Telemetry Proof Pack</a> <span class="badge badge-beta">Beta</span></li>
    </ul>
  </div>
  <div class="cops-card">
    <h3>🔍 Detection &amp; Hunting</h3>
    <p>Guide SOC alert triage with rival hypotheses, stress-test 12 Microsoft Sentinel KQL hunts, trace cloud lateral movement paths, and enrich indicators.</p>
    <p><strong>Plugins:</strong></p>
    <ul>
      <li><a href="plugin-guide.html#soc-investigation-workbench">SOC Investigation</a> <span class="badge badge-beta">Beta</span></li>
      <li><a href="plugin-guide.html#sentinel-hunt-workbench">Sentinel Hunt</a> <span class="badge badge-beta">Beta</span></li>
      <li><a href="plugin-guide.html#attack-path-workbench">Attack Path</a> <span class="badge badge-experimental">Experimental</span></li>
      <li><a href="plugin-guide.html#detection-quality-workbench">Detection Quality</a> <span class="badge badge-beta">Beta</span></li>
      <li><a href="plugin-guide.html#threat-intelligence-enrichment">Threat Intelligence</a> <span class="badge badge-experimental">Experimental</span></li>
    </ul>
  </div>
  <div class="cops-card">
    <h3>🔑 Identity &amp; Access</h3>
    <p>Audit Microsoft Entra ID exports, map scoped Active Directory relationships, and plan secrets remediation from redacted imported evidence.</p>
    <p><strong>Plugins:</strong></p>
    <ul>
      <li><a href="plugin-guide.html#entra-identity-workbench">Entra Identity Workbench</a> <span class="badge badge-beta">Beta</span></li>
      <li><a href="plugin-guide.html#ad-assessment-workbench">AD Assessment Workbench</a> <span class="badge badge-experimental">Experimental</span></li>
      <li><a href="plugin-guide.html#secrets-remediation-workbench">Secrets Remediation Workbench</a> <span class="badge badge-experimental">Experimental</span></li>
    </ul>
  </div>
  <div class="cops-card">
    <h3>🛡️ Vulnerability Management</h3>
    <p>Correlate advisory CVEs with SBOM and call-graph evidence, inspect pull request diffs, and assess imported cloud, supply-chain, segmentation, and TLS artifacts offline.</p>
    <p><strong>Plugins:</strong></p>
    <ul>
      <li><a href="plugin-guide.html#exposure-triage-workbench">Exposure Triage</a> <span class="badge badge-beta">Beta</span></li>
      <li><a href="plugin-guide.html#exploit-validation-workbench">Exploit Validation Workbench</a> <span class="badge badge-experimental">Experimental</span></li>
      <li><a href="plugin-guide.html#patch-security-review">Patch Security Review</a> <span class="badge badge-beta">Beta</span></li>
      <li><a href="plugin-guide.html#artifact-security-workbench">Artifact Security Workbench</a> <span class="badge badge-experimental">Experimental</span></li>
      <li><a href="plugin-guide.html#network-segmentation-workbench">Network Segmentation Workbench</a> <span class="badge badge-experimental">Experimental</span></li>
    </ul>
  </div>
  <div class="cops-card">
    <h3>⚔️ Offensive Security</h3>
    <p>Plan bounded reviews, reconcile approved Kubernetes context, classify imported host observations, validate engagement scope, evaluate prompt-injection resistance, and assess imported web/API artifacts.</p>
    <p><strong>Plugins:</strong></p>
    <ul>
      <li><a href="plugin-guide.html#attack-surface-planner">Attack Surface Planner</a> <span class="badge badge-experimental">Experimental</span></li>
      <li><a href="plugin-guide.html#kubernetes-assessment-workbench">Kubernetes Assessment Workbench</a> <span class="badge badge-experimental">Experimental</span></li>
      <li><a href="plugin-guide.html#host-assessment-workbench">Host Assessment Workbench</a> <span class="badge badge-experimental">Experimental</span></li>
      <li><a href="plugin-guide.html#offensive-engagement-workbench">Offensive Engagement Workbench</a> <span class="badge badge-experimental">Experimental</span></li>
      <li><a href="plugin-guide.html#foundry-agent-harness">Foundry Agent Harness</a> <span class="badge badge-beta">Beta</span></li>
      <li><a href="plugin-guide.html#web-api-assessment-workbench">Web and API Assessment Workbench</a> <span class="badge badge-experimental">Experimental</span></li>
    </ul>
  </div>
  <div class="cops-card">
    <h3>🚨 Incident Response</h3>
    <p>Review local containment plans and resource blast radius, with synthetic approval, receipt, rollback, and expiry fixtures.</p>
    <p><strong>Plugins:</strong></p>
    <ul>
      <li><a href="plugin-guide.html#incident-response-sandbox">Incident Response Sandbox</a> <span class="badge badge-experimental">Experimental</span></li>
    </ul>
  </div>
  <div class="cops-card">
    <h3>📋 Governance &amp; Compliance</h3>
    <p>Map dated imported evidence to control frameworks and preserve supported, missing, stale, and unknown states. Fixture results do not establish operating effectiveness.</p>
    <p><strong>Plugins:</strong></p>
    <ul>
      <li><a href="plugin-guide.html#governance-evidence-workbench">Governance Evidence Workbench</a> <span class="badge badge-experimental">Experimental</span></li>
    </ul>
  </div>
</div>

For a side-by-side comparison of problem statements and operational playbooks, see [When to Use Each Plugin](plugin-guide.md).

Run a checked example from the [plugin workflow index](plugin-playbacks.md), or
follow [Investigate possible malicious access](investigate-malicious-access.md)
through malicious, benign, and insufficient-evidence cases.

---

## 27 Specialist Agent Profiles & Dynamic Routing

Browse the [27 specialist profiles](specialist-agents.md) to compare their
responsibilities. The diagram groups profiles by subject. A recommendation
is advisory. [Independent trials](verification/v0.1.0.md#routing-evidence)
found that many ordinary requests still lead to unnecessary questions.

```mermaid
flowchart LR
    TASK["Incoming Security Task"] --> ROUTER["Deterministic Router<br/>cops route"]
    ROUTER --> SPEC["27 Specialist Profiles"]
    SPEC --> OFF["Offensive Security<br/>Pentest, Red Team, AI Red Team"]
    SPEC --> DEF["Defensive & Detection<br/>Sentinel KQL, Threat Hunter, SOC"]
    SPEC --> DFIR["Incident Response & Forensics<br/>Blast Radius, Collector, Malware"]
    SPEC --> IAM["Identity & AppSec<br/>Entra ID, AD, Exposure, Code Review"]
    SPEC --> GOV["Governance & Efficacy<br/>Purple Team, Logging Architect"]
```

For high-risk requests, the router proposes a **Triad Orchestration** plan with a Primary Specialist, Domain Skeptic, and Evidence Auditor. The proposal does not start agents. Execution requires separately validated concrete actions, scope, and authorization.

Learn more in the [Specialist Agents Guide](specialist-agents.md).

---

## Documentation Quick Links

- [Prepare and verify six harnesses](harness-compat.md)
- [Install the offline Phase 1 pack](skill-installation.md)
- [Lab-engine retirement and archive custody](decisions/0002-lab-engine-retirement.md)

- [5-Minute Quickstart Guide](getting-started.md): Installation, diagnostics, and running your first demo.
- [Plugin Selection Guide](plugin-guide.md): Clear criteria on when to reach for each plugin.
- [27 Specialist Agents](specialist-agents.md): Agent catalog, clarification, optional classifier routing, and Triad safety.
- [ATT&CK Matrix (v18.0)](COVERAGE_MATRIX.md): Mappings and validation state across all capabilities.
- [Sharing packages across assistants](PORTABILITY.md) explains which checks to run for each host.
- [Contributor Guide](contributing.md): Development environment setup, adding plugins, and test gates.
- [Troubleshooting](troubleshooting.md): Step-by-step solutions for common setup issues.
- [Security Model](SECURITY_MODEL.md): Threat modeling, prompt injection resistance, and readiness modes.
- [Engagement Contracts Specification](../specs/engagement-contracts.spec.md): Schema contracts for engagements, scenarios, action plans, and findings.
- [Offline Engagement Reporting](ENGAGEMENT_REPORTING.md): Build scoped JSON and Markdown assessments from local contracts and evidence.
- [Engagement Findings and Reporting Specification](../specs/engagement-findings-and-reporting.spec.md): Assessment labels, evidence joins, and trust limits.
- [Historical Credential and Evidence Handling Specification](../specs/credential-evidence-handling.spec.md): Archived execution contracts and storage/retention requirements; see the [retirement record](decisions/0002-lab-engine-retirement.md) for the removed runtime.
- [Pinned Scenario Registry](../specs/pinned-scenario-registry.spec.md): Pinned research sources and canonical scenario registry.
- [Historical Protocol Topic Reconciliation](PROTOCOL_TOPIC_RECONCILIATION.md): Pinned 70-topic coverage, environment limits, and legacy model evidence boundaries.
- [Capability Reconciliation](../specs/capability-reconciliation.spec.md): Operational readiness taxonomy and truth-in-advertising invariants.
