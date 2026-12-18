# COPS changelog

## Unreleased

- Record the [18 December repeats](docs/verification/v0.1.0.md#workbench-results-on-18-december)
  at `762d6d9d`. The two offline builds agreed. One local model misread
  both the SOC Investigation and Detection Quality reports in direct,
  Codex and OpenCode trials.

- Ask which sign-in records to review when a preferred time range and the
  entire export are both options. A whole-file answer leaves the file
  closed if a separate period limit or an advice-only request still applies.
  An explicit assessment ending with “and provide advice” can proceed
  within the original limits.

- Document [the offline checks and remaining work](docs/verification/v0.1.0.md#workbench-results-on-18-december)
  for the three beta workbenches, including which examples used installed
  commands and which results came from saved displays.

- Give each verification run its own branch and record name. Explain how
  to compare the SOC mailbox handoff with its source and how to recognize
  stale Detection Quality reports after a failed replay.

- Ask which records to use for “Review morning sign-ins for unusual
  account access.” Keep separate permission limits in force even after
  a reply requesting the whole export.

- Accept explicit replies asking to review every sign-in in an approved
  export even when the operator first says “Everyone, please.” That phrase
  alone leaves the file closed.
- Recognize direct requests to assess a full sign-in export. Keep the
  export closed for instructions quoted from an earlier request, pending
  permission or a restriction such as “for just one region”.
- Ask what to check when someone requests help with an attached sign-in
  export. A bare “yes” leaves the export closed.
- Ask which sign-ins to include when the operator is choosing between
  record groups. Accept “We’ve decided” followed by an explicit request
  to review the entire export. Keep the file closed when a decision
  from someone else is still pending, even after a whole-file reply.
  Keep a grant for a subset in force across both turns. A preference
  for certain records can still change when the full file is authorized,
  even in the same sentence. Treat “I’m asking for a read on whether…”
  as an assessment request. A separate instruction to ask someone first
  still prevents a read.
  Ask which records to use when the operator explicitly requests a choice
  between the export and a time period. Recognize a whole-file reply
  that also asks whether the activity looks ordinary or unusual.
  Distinguish “I can’t tell whether any sign-ins look unusual” from
  uncertainty about permission. Accept a direct request to compare
  possible findings. Keep the file closed if a paired answer repeats
  the same outcome or someone else must decide which records to use.

- Reject Detection Quality playback when any expected match lacks required
  telemetry, even if other cases match. The direct suite flags the same rule
  for review. Restore the input and rerun to obtain a new passing summary.

- Avoid a spurious storage failure when concurrent starts of the same request
  overlap SQLite removing a private rollback journal.

- Recognize requests for a sign-in assessment, incident response, a Sentinel
  rule, Entra permissions, logging, detection quality or audit evidence.
  Ask which result or input to use when the request leaves a choice open.
  Keep a sign-in export closed when a quotation might restrict the review.
  Distinguish a question about how a rule works from a missing input, and
  distinguish recorded evidence from a request to design logging.
  Explain the suggested specialist and next step. Evaluate everyday wording
  separately in [#336](https://github.com/sodejm/cops/issues/336).

- Load the specialist registry from installed wheels. Document which playbooks
  need a source checkout and how to repeat, recover and clean up local runs.

- Track local SOC investigations across case revisions, seven role handoffs and
  four report formats. Use `cops ask` or the installed review skill to start from a
  redacted sign-in export. Live refresh remains outside the offline workflow.
  Technical assessment v2 shows both sign-in hypotheses and open questions.
  Saved v1 assessments retain their original rendering unless the operator
  selects the newer view.

- Check the requested assessment and its scope before reading a sign-in export.
  A recognized refusal stops the review. To answer a scope question, repeat
  the request with `--reply` and both file options. A partial answer can leave
  the review on hold.

- Reject inconsistent Detection Quality fixtures and keep uncertain Exposure
  Triage matches unresolved. Neither workflow contacts a provider.

- Add one immutable catalog of 19 stateless supplied-data operations behind the
  `cops tools` CLI and local stdio MCP: ten artifact assessments, six SOC case
  transformations, and three work-request helpers. Closed schemas and bounded
  result envelopes keep discovery inert and declare no network access, durable
  writes, sample execution, or execution authority. Catalog skill references
  record source provenance rather than installed runtime paths. The direct
  operations remain stateless when used through the lifecycle controls below.
- Add five durable run operations and two bounded delegation-evidence
  operations to the same `cops tools` CLI and local stdio MCP catalog. Queue and
  resume any of the 19 direct requests across process restart; verify status,
  terminal cancellation and bounded recovery through one private RunStore event
  model. Bind each run to a bounded snapshot of installed COPS Python sources
  and packaged or declared runtime assets, reject drift before handler
  execution, and reserve recovery plus terminal capacity at the event-history
  ceiling. Reject unsafe or legacy configuration, symlinked or tampered
  storage, conflicting idempotency, concurrent claims, delegation substitution,
  every second generic delegation acceptance including identical redelivery,
  and fake authority. Preserve terminal cancellation when an active evaluator
  crashes, without rerunning the handler. The lifecycle adds no peer transport,
  agent launch, network access or execution authority. The separate PR #394
  Detection Quality specialist-return receipt remains idempotent for an exact
  typed return.
- Add two inert feature-inventory operations to complete the fixed 28-operation
  registry. Generate 278 explicit feature rows, the operations catalog, four
  operation schemas, and 23 package manifests from reviewed inputs. Preserve
  one unresolved dynamic CLI declaration as unsupported and keep
  `package_feature_complete=false`; inventory queries never scan or import
  plugin code and always return `execution_authorized=false`. Add a deterministic
  standalone exporter and pre-import launcher verification for an exact closed
  runtime inventory. Bundle digests and metadata provide consistency and
  post-export tamper detection only, with `authenticity=false`; they do not
  establish provenance, source trust, live-provider qualification or execution
  authority. The [#334 reconciliation](docs/issue334-reconciliation.md)
  links all twelve draft scenarios to merged implementations and adds regression
  tests for delegation binding changes and retired operation rejection.
- Retire the lab engine, worker entry points and live provider dispatch. The
  offline Phase 1 pack continues to process local evidence. The
  [retirement record](docs/decisions/0002-lab-engine-retirement.md) identifies
  the verified source archive and its custodian.
- Consolidate cloud posture, supply-chain and TLS checks into Artifact Security,
  and compliance checks into Governance Evidence. Keep the 38 installed skill
  IDs available and show the replacement when a caller selects a retired package.
- Add `make test-fast` for quick contributor feedback and share the offline
  validation runner between local checks and CI.
- Exercise saved API inventory inputs through the installed offline workflow,
  including input rejection and redaction in exported evidence.

### Earlier changes

- Collect bounded local Windows service DACL configuration evidence without
  modifying services. Add an actual SCM vulnerable/corrected/denied acceptance
  fixture with verified cleanup after success and failure, gated on Windows CI.
  Include broad-owner implicit write-DACL rights and OWNER RIGHTS suppression.
  Inject status-query failures to verify deletion and preserved cleanup errors.
  Keep unsupported descriptors and remaining native capability gaps explicit.

- Associate Actions checkout inputs with their owning step regardless of key
  order. Exclude adjacent steps, environment mappings and block scalars; report
  duplicate or unsupported input mappings as partial evidence.

- Keep conditional IAM Allow statements unresolved across AWS and Terraform
  inputs. Conditional public principals and wildcard actions no longer become
  verified exposure observations without policy evaluation evidence.

- Keep workflow discovery, validation, and unsigned fixture playback usable
  without optional site packages. Ed25519 evidence signing now loads the
  `crypto` extra only when requested and fails explicitly when unavailable.

- Bind API replay approvals to exact requests, session contexts and complete
  budgets, pin scoped DNS connections, enforce redirect and deadline boundaries, and preserve HTTP
  error responses as evidence. Exercise actual services with signed, persisted
  approvals, use owned execution snapshots, and reject malformed framing,
  post-approval drift, unverified TLS and cross-origin retained bodies or credentials.

- Bound the executable SQL laboratory to its reviewed attack seed, parameterize
  other submitted values, and separate static scanner examples from runtime
  component evidence. Preserve real SQLite/HTTP correction and hash binding.

- Hash exact API import bytes, reject conflicting provenance and raw HTTP
  authorities, and redact URL credentials and query values throughout persisted
  inventory and replay evidence while binding approvals to lossless requests.

- Record revision-bound expansion acceptance, including 13 passing isolated
  laboratory cases, held-out routing results, fixture digests and capability
  limits. Keep unavailable native-platform and production validation incomplete.

- Install hash-pinned synthetic dependency wheels offline, verify installed source,
  and exercise vulnerable/corrected behavior through actual HTTP requests. Require
  tampered-wheel rejection, insufficient-evidence handling and cleanup in the
  isolated laboratory gate; keep installer and platform limitations explicit.

- Require offline SARIF conformance in the portable gate using the unmodified,
  hash-pinned official schema and OASIS notices. Verify vulnerable, corrected and
  inconclusive exports and reject malformed reports without optional test skips.

- Bind exposure audits to exact endpoints, collection windows, DNS addresses and
  authentication evidence. Add actual isolated DNS playback, vulnerable/corrected
  HTTP checks and insufficient-evidence cases; DNS failures verify cleanup.

- Bind consent remediation to complete tenant-scoped exports and exact grant,
  client and application identities. Verify actual synthetic grant revocation
  without interrupting unrelated access; incomplete evidence remains unresolved.

- Bind CVE workflow evidence to exact component versions and source digests,
  record actual laboratory invocations, reject unrelated or malformed evidence,
  and add a distinct corrected-component profile.

- Add pinned, air-gapped Kubernetes containment acceptance with real pod traffic,
  metadata audit logs, plan-bound approvals, and restoration after success,
  failure and cancellation. Require its evidence alongside all twelve service
  cases in the strict laboratory gate.

- Extend pinned Git-history scanning to bounded potential GitHub PAT, AWS identifier,
  Bearer and PEM private-key patterns with redacted provenance, correction cases,
  and explicit validity and coverage limits. Preserve synthetic revocation correlation.

- Add pinned offline certificate-chain and RS256 verification with explicit local
  trust, bounded inputs, content-free outcomes and unknown prerequisite handling.
  Exercise mTLS client authorization and compare offline verification with actual
  ephemeral TLS/JWT service acceptance; production trust and revocation remain separate.

- Add bounded typed firewall and Kubernetes NetworkPolicy predictions, explicit
  flow observations and TTL-bound DNS evidence with correction playback. Unknown,
  stale or contradictory inputs cannot establish effective segmentation.

- Add POSIX raw disk/memory integrity import with bounded streaming, digest-bound
  custody assertions, explicit permission references, and no-follow file access.
  Laboratory acceptance imports actual acquired copies and rejects tampering;
  filesystem/memory analysis and native acquisition remain unsupported.

- Add a registered Linux EVTX importer with pinned parser prerequisites, source
  checksums, resource limits, redacted Sysmon records, and binary correction fixtures.
  Native Windows acquisition remains unvalidated.

- Add centralized Specialist Cybersecurity Agent Profiles directory (`agents/`) with 27
  callable agent profiles across offensive security, defensive operations, incident
  response, digital forensics, identity governance, and compliance.
- Implement deterministic artifact and plain-language routing (`cops.routing` and
  `python3 -m cops route`) with calibrated scores, clarification, skill recommendations,
  and direct mentions. An explicitly configured classifier can assist uncertain routes.
- Propose Triad handoffs for critical operations (Primary Specialist, Domain Skeptic,
  Evidence Auditor). Routing does not start agents or authorize execution.
- Implement Interactive Authorization Gate (`cops.authorization`) with terminal prompts,
  signed execution authorizations bound to concrete plans, a one-use approval store,
  and fail-closed non-interactive behavior. Legacy checksum receipts are rejected.
- Add contributor skill `route-security-specialist` synchronized across agent platforms.
- Add CLI commands `cops route` and `cops specialists`.
- Add context-aware `cops explain`, execution previews, SARIF/JUnit/revision-bound
  Markdown report exports, typed workflows, and purple-team evidence handoffs.
- Add compliance, cloud posture, supply-chain CI/CD, secrets remediation, network
  segmentation, and TLS/crypto packages, and integrate the API inventory/replay
  workbench without replacing its formats. Extend existing packages with bounded
  offline artifact assessments and documented unsupported inputs.
- Add machine-readable playbooks and walkthroughs for all 25 packages, six integrated
  workflow definitions, synthetic fixtures, and portable runtime/asset synchronization.
- Execute five integrated service chains with typed prior outputs, exact action and
  destination approval binding, one-use authorization, signed redacted credential
  evidence, actual service activity, and verified restoration. Preserve synthetic
  emulator and production-integration limits in every report.
- Require every expected telemetry predicate on purple-team alerts. Verify all
  four outcomes using labeled views of captured service activity and execute the
  generated Sigma/KQL subsets against attack and benign events.
- Reject equal and conflicting duplicate expected telemetry field paths with a
  stable error before purple-team handoff output, evidence classification, or
  Sigma/KQL proposal generation. Preserve unique-field handoff digests and rule
  semantics.
- Add `make check-laboratory` as a separate required readiness gate. Functional
  loopback tests alone leave laboratory readiness incomplete. The Docker path uses
  a preinstalled immutable image, inspected isolation, real service activity,
  correlated telemetry, and verified restoration; live production validation remains
  separate. See [migration](docs/EXPANSION_MIGRATION.md) and
  [acceptance](docs/EXPANSION_ACCEPTANCE.md).

- Add COPS SOC Investigation Workbench with two Codex skills, a local case planner,
  evidence and scope checks, branching next-step selection, and tested Sentinel
  vendoring. Canonical Sentinel skills/catalog integration is pending and blocks
  query handoffs and release validation.

- Position COPS as a cybersecurity project for plugins, agents, and skills; document the included capabilities and focused GitHub topics.

- Adopt PARK's portable repository contract, contributor skills, generated Claude
  adapters, documentation, GitHub templates, and validation workflow.
- Integrate plugin validation, unit tests and BDD scenarios into `make check`.
- Rename project documentation and plugin display names to COPS (Copilot
  Operations Plugins for Security), preserving package and marketplace IDs.
- Add the COPS shield and copilot logo, naming guidance and template provenance.
- Correct stale scanner paths and unsupported setup, model and release claims.

Plugin release history remains in
[plugins/logging-telemetry/security-logging-advisor/CHANGELOG.md](plugins/logging-telemetry/security-logging-advisor/CHANGELOG.md).
