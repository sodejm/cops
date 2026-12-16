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

For a specific goal, try `cops route "Please check this unusual login."`
The SOC analyst can match the whole request. "Why did this alert fire?"
leaves the subject open. The router can also recognize bounded variations
of questions about incident response, Entra access, Sentinel rules, logging,
detection and audit evidence.

“Please, check our Sentinel rule for syntax errors!” works with or
without the comma and exclamation point. A complete request match names
the specialist. “Help me plan a threat hunt” offers the Sentinel KQL
Engineer and Threat Hunter and asks about the outcome and available
evidence. You can start without a query.

For requests that span sentences, test the subject and the decision
separately. “We changed the group memberships” supplies context. “Which
permissions are excessive?” asks for a decision. If you extend the pairs
in `cops/routing/_outcomes.py`, test both together and include an unrelated
follow-up, a deferred request and a second competing decision. Count
new, independently withheld questions separately from these examples.

To add a whole request, put `request: ` followed by an ordinary sentence
in `symptom_triggers`. Include a subject and a goal. Check the
[matching rules](../specs/routing-context-preview.md#routing) and test a
similar question that lacks the subject. Keep broader examples in
`example_prompts`. Those influence rank without adding a whole-request
match. A high rank in the JSON candidate list alone does not select a
specialist. When clarification is needed, named sign-in records or a
security incident report can prompt a relevant choice and a request
for redacted evidence. A generic reference to a CSV or report leaves the choice open.
For example, “I have the incident recovery document” leaves the objective
open. “Please review the incident recovery document” requests a review.
An explicit “Do not coordinate incident recovery” suppresses the inferred
response recommendation. A separate request to review a recovery plan
can still receive a recommendation when the user asks to delay recovery.
Withdrawing an alert or incident report review pauses routing before the
optional classifier runs. For example, “Review my sign-in alert. Do not
review the policy document” keeps the alert choice in the clarification.
“Skip my login alert, and can you check the incident timeline?” keeps
only the incident review choice. A list such as “Skip my login alert and
the incident timeline” withdraws both reviews.
“Do not cancel the review” keeps the review active. So does “Check this
sign-in alert and tell me whether to stop the investigation.” To cancel,
give a direct instruction such as “Stop the investigation.” After withdrawing
one alert, ask explicitly to review another alert to restore that choice.
Mentioning another alert alone leaves the review paused. COPS tracks
evidence categories here and cannot identify individual documents.
A bare “Never mind” pauses all reviews. In “Cancel the review. Please
check the incident timeline.” only the incident choice returns. You
still need to confirm the evidence before continuing.
“If it is a false positive, stop the investigation” leaves the review active.
Likewise, “Check the incident timeline if authorized” cannot reopen a
canceled review. In “Check the incident timeline to determine if containment
worked”, the review is immediate. After a cancellation this restores the
timeline choice and still requires confirmation. Put an immediate
instruction in a separate sentence.
These rules recognize
common phrases and clause boundaries. State one task per request if
the scope is unclear. Explicit evidence choices and manual specialist
selection remain available.

For example, “Do not review our Entra permissions” declines that task.
“Translate this sentence: 'Review our Entra permissions'” asks about
wording. Neither request should select a specialist by topic. When a
user asks for one of two reviews, such as “Review our Microsoft Sentinel
rule or review Entra role assignments,” ask which task to prioritize.
Try a positive request with a constraint as well. “Review our Microsoft
Sentinel rule. Do not include names” still asks for a review.

The registry is `agents/registry.json`; the matching Markdown contracts are under `agents/profiles/`. Fixture success and synthetic evidence do not establish production coverage or live validation.

Scoping, clarification, and drafting can start before the user supplies evidence
needed for validation. Critical profiles include independent skeptic and
evidence review in their proposed Triad. Routing and handoff receipts record
those decisions. Active execution, worker dispatch, and laboratory operations
are retired. See the [specialist guide](../docs/specialist-agents.md) for review
roles and [skill bindings](../docs/SKILLS.md#specialist-workflow-bindings) for
the local assessment commands.

## Request a review of supplied evidence

Name the evidence and the result you want from the review. These requests
cover local, advisory work with synthetic or redacted inputs.

| Evidence | Example request |
| --- | --- |
| Test event logs | Make a timeline from the supplied test event logs. |
| TLS certificate inventory | Check which TLS certificates expire first in the supplied inventory. |
| Build provenance records | Check which source revision produced the artifact in the supplied build records. |
| Redacted exposure summary | Draft a remediation checklist from the redacted exposure summary. |
| Approved network policy summary | Draft an allowed traffic table from the approved network policy summary. |
| Cloud policy summary | Make a cloud policy evidence checklist from the supplied policy summary. |

“Check whether our test event reaches the logs” applies to the forensic
collector, detection engineer and compliance auditor. Choose the review that
fits the result you need. Routing recommends a specialist or asks a question.
It takes a separate step to review any evidence.

## Administrative records

Use these recommendations for reviews of supplied, offline paperwork. Name
the document and what you want checked.

| Specialist | Example request |
| --- | --- |
| Host | Check the supplied Linux baseline worksheet against our checklist. |
| Kubernetes | Check the supplied Kubernetes worksheet against the approved namespace list. |
| Active Directory | Check the supplied Active Directory group owner list against the signed directory records. |
| AppSec | Check the supplied patch notes against the signed review checklist. |
| Threat intelligence | Check the supplied threat summary to see whether the cited reports support the attribution. |
| API security | Check the supplied API policy notes against the approved service rules. |
| Cloud posture | Turn the sample cloud service review log into a list of missing approvals by reporting period. |
| Forensic collection | Sort the entries in this rehearsal incident log by event date. |
| Network segmentation | Sort these practice network separation agreements by approval status. |
| Secrets remediation | Group our masked remediation worksheets by responsible manager. |
| Supply chain | List the suppliers in these sample software provenance statements. |
| TLS and cryptography | Group these SSL certificate renewals by due date. |
| AI assessment | Summarize the consent decisions documented in this redacted assistant transcript. |
| Threat hunting | Check this existing hunt log coverage plan for missing source owners. |
| Static file analysis | Summarize the file metadata recorded in this completed static lab report. |
| Exposure triage | Put the supplied remediation backlog in order using its recorded priorities and due dates. |
| Purple team coordination | Summarize attendance and documented coverage from the approved tabletop notes. |

Each match recommends a specialist for the requested document review.
Read the specialist charter for evidence expectations before sharing records.

## Review a registry change

For [#336](https://github.com/sodejm/cops/issues/336), aim for at least 15
distinct `symptom_triggers` per profile. Include everyday descriptions of
the problem, not just product names. Use `anti_triggers` for misleading
matches. Check the opening goal of each bundled skill against its registered
owner. Test independent paraphrases, vague requests and refusals separately
from the examples in the charter. Keep a new evaluation set private until the
candidate and expected answers are fixed. The [routing specification](../specs/routing-context-preview.md#qualification)
distinguishes these targets from current coverage.
