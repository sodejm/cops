# Routing, Repository Context, and Execution Preview Contract

## Routing

The router consumes the canonical `symptom_triggers`, `artifact_triggers`,
`anti_triggers`, and `example_prompts` fields from each registered specialist.
Legacy `intent_keywords` remain a compatibility input while registries migrate.
Routing is deterministic by default and combines exact phrases, extracted artifact
features, BM25 term relevance, and conservative fuzzy matching.

A complete question about whether a login was typical for an account routes
to SOC Investigation. Questions about missed test cases or false alarms from
rules route to Detection Quality. Keep quoted, withdrawn and ambiguous
requests paused. When supplied evidence points to a different outcome, ask
which outcome to prioritize before selecting a specialist.

A request for an offline document review needs both a subject and an
outcome. The single-sentence rules cover Active Directory, API, application
patches, cloud, exercise logs, host baselines, Kubernetes, network policy,
redacted remediation, build provenance, threat intelligence and certificates.
For instance, “Which Active Directory teams have different managers on the
two supplied rosters?” names the subject before the source. The rosters
identify where to look. A second specialist's register cannot serve as a
neutral source. “List the provisions without approvals in this API
agreement” asks for missing fields in a named record. An author can also
compare footnotes with the record’s own bibliography. A reference to
another publication leaves the comparison outside this rule.

The forensic collector can arrange events from a rehearsal
log, tabletop exercise or fictional incident record in chronological
order. A request may specify where to place undated entries or keep tied
events together. A generic activity log, a request to discard records or
a second task falls outside this rule. Planning a response exercise is
a separate goal.

These rules recommend an advisor only. A topic, a column name or a
formatting preference alone earns no extra score. See the
[examples](../agents/README.md#administrative-records).

A canonical symptom beginning with `request: ` matches only a complete
request. For example, “Investigate an unusual login” also matches “Please
check this suspicious sign-in.” The comparison allows known courtesies,
articles, spellings, leading verbs and source descriptions. It keeps an
explicit account or incident subject when a follow-up depends on it.
A remaining key needs at least two terms. Extra goals, negation and
quoted instructions cannot match by substring under this rule.
A comma after “please” or “kindly” and a final exclamation point
are optional. Explain the match by naming the specialist. Registry
examples can include follow-up steps the user has not requested.
For example, “Find context for this suspicious indicator” recommends
the owner of the published skill. The recommendation grants no authority
to look up an indicator. Quoting the request or asking to copy a
bibliography earns no complete-request credit.
Plain symptom phrases still score independently. Legacy
`intent_keywords` treat the prefix literally.

Keep whole requests out of the BM25 document and fuzzy matching. Otherwise
a large example list can change the score for an unrelated question.
Count a match once per specialist, even if two entries normalize to the
same request. At the normal confidence conversion `1 - exp(-score / 7)`,
a score of about 7.35 reaches 0.65. A complete request adds eight points,
or about 0.68 confidence on its own. Other evidence, exclusions and the
lead requirement still apply. If two profiles own a workflow, verify
that both appear in clarification when their scores meet the minimum
confidence and fall within the lead gap. The shared request “Help me
plan a threat hunt” offers the Sentinel KQL Engineer and Threat Hunter
as choices for offline planning.

For seven offline profiles with a canonical `request: ` entry, a short
English request can also earn those eight points by naming a topic and
asking for a specific outcome. For example, in “We changed the role
assignments. Which permissions are excessive?”, the first sentence gives
context and the question asks for an access decision. An earlier sentence
alone cannot supply the requested decision.

The pairs in `cops/routing/_outcomes.py` cover sign-in triage, incident
response, Sentinel queries, permissions, logging design, detection quality
and audit evidence. This rule skips quoted text, common requests to defer
work and text over 512 characters. Other scoring rules still apply.
A whole request and a topic with an outcome earn the same eight points
at most once per specialist. If multiple pairs match, ask which outcome
to prioritize before consulting any optional classifier. Preserve an
explicit specialist selection and any choices tied to declared evidence.

A missing rule version can prevent selection of an input. Forgetting
what an operator does leaves the rule available for review. Similarly,
“recorded logs” describes existing evidence. A question about what the
application should record asks for a logging decision. Assessing unusual
activity in authentication records belongs to SOC.

For short questions with a broad outcome such as “What stands out?”,
require a matching subject in that same sentence. “Which login records
stand out?” asks for an assessment. Mentioning a login report in one
sentence and asking about a font in the next leaves the specialist
unassigned. Likewise, asking how many pages a logging schema has gives
no reason to recommend its designer. These examples exercise the
advisory preview only.

A two-sentence request can also name a record and then ask for a
specific decision about it. For example, “I have the login alert.
Should I keep that case open?” asks SOC for a decision. A question about
a separate document or a request to translate the text supplies no such
decision. The preview can recommend the secrets remediation specialist
for a redaction approval log on an already sanitized report. In that
case, “incident report” names the document. A separate incident response
request still counts as a competing goal. A recommendation grants no
approval and opens no files.

Distinguish a single case from a measurement across cases. “Is this
alert a false alarm?” asks SOC to judge one alert. “How often was the
warning a false alarm in the labelled alerts?” asks Detection Quality
to assess a set. A request to express a summary as a Kusto query can
name its audience or describe its grouping. Translating the wording of
a supplied query into another language leaves the specialist unassigned.

Requests can also name an action and its subject, such as checking which
role assignments grant unnecessary access. The router uses these pairs
for the same seven profiles and counts a complete request only once.
Some prompts explicitly leave the input, version or scope undecided.
When the router recognizes such a choice, it asks for clarification before
consulting an optional classifier. Neither a topic match nor a high score
can choose an input for the operator.

For permission records, “Which role does this permission come from?”
asks about the source of access. “If permission comes through, which
boxes are empty?” asks about a form. The phrase “permission comes”
alone earns no credit for an access review. Questions that can be answered
with yes or no must name a source such as a role, team or individual
grant. Mentioning a sponsor on a form differs from asking the reviewer
to identify the sponsor or find records that lack one. Keep timing, delivery,
conditional permission and a refusal to review the records in the
negative tests.

When a user asks for a deliverable, match it to the task. A worksheet
can be the source of a query or the object of a review. A request to
translate a metric into a Kusto query names an output language. Editing
a quoted sentence is different. Keep extensions attached to filenames
when looking for an action so that a filename like `permissions.csv`
does not count as an instruction to review access. An unspecified
metric or source can still require a question.

Every result uses schema version `cops.routing-decision/v2`, has either `routed` or
`clarification_required` status, and includes ranked candidates with reasons,
normalized confidence, purpose, permissions, and required authorization. A result
requires clarification when the leading confidence is below 0.65 or when the lead
over the next candidate is below 0.15. There is no implicit SOC fallback.

Default terminal text shows the interpretation, purpose and next step for a
clear route. When the goal is unclear, it asks one question and shows up to
three labels and short purposes. `--details` exposes the registered tools,
identifiers, scores and input tiers. JSON retains its existing fields and
includes the new guidance in `next_steps` and `clarification`. The Detection
Quality scope question lists fixture and local-data choices in
`clarification.scope_options`. The caller can declare evidence categories with
`--input-kind` on either router CLI or on `cops explain`. Recognized plain-language
evidence descriptions also guide weak matches. Supported categories have an
offline defensive shortlist with a specialist ID, purpose, suggested input,
registered tool names, and required permissions. Generic formats such as CSV
and JSON do not identify a specialist on their own.

Declared evidence must agree with an otherwise decisive automatic route.
Evidence categories alone and conflicts between the goal and evidence require
clarification, with no optional classifier override. An exact profile ID or
`--select <specialist-id>` supports intentional selection. The flag validates
the registered profile and preserves the original request without rescoring.
The router treats evidence categories as descriptions and does not read any
artifacts based on them.

After explicit selection, check for a declined action, a quoted editing
or translation task, or alternatives before assigning a specialist.
Recognized phrases such as “Please do not review” pause inference.
An instruction to omit names does not withdraw a review. A declared
input can still supply choices. These checks use a limited set of
verbs and sentence patterns and do not interpret arbitrary prose.

A future condition can qualify a stop or restart. For example, “Stop
the review when our manager replies” leaves the current request in place.
Both the evidence parser and the general cancellation check use the same
clause boundaries. “Cancel it” withdraws a request immediately.

A recognized cancellation with no other active evidence choice keeps
the existing `clarification_required` wire status. The message puts
the review on hold and asks for no reply. The result offers no
specialist, skill or next input. When the user is still choosing a task,
the question can name two competing outcomes or a missing input such
as the reference column. Neither path calls the optional classifier.

Ask which task to do first when the user gives separate reviews
equal priority, asks for a choice between two activities or names
different subjects without choosing one. For example, “Is this about
permission roles or missing audit evidence?” leaves the task open.
A rule review can still include both syntax and field names. A new
review of the audit evidence would require a separate decision.
Check these choices before using a provider or a score to break a tie.

For “review X or check Y”, ask which task to prioritize without calling
the optional classifier. With no evidence guidance, score up to three
explicit actions separately. Offer the distinct specialists in request
order only if each action clears the usual confidence and lead thresholds
and each task has a different owner. Label reasons by task.
If the list exceeds three actions or the scores leave a task unclear,
ask in words without favoring one option.

An optional classifier receives only redacted feature names and counts plus the
registered specialist identifiers. The caller must specify its model, deadline,
and token budget. An unavailable classifier, invalid response, exceeded deadline,
or exhausted budget produces a clarification result.

Published catalog examples and held-out evaluation prompts are separate data sets.
The held-out suite contains at least ten clear prompts per registered specialist
and at least one hundred ambiguous or negative prompts. Its acceptance threshold
is 95 percent overall and 90 percent for every specialist.

## Qualification

The 95% and 90% thresholds above belong to the checked-in
[v1 regression test](../tests/test_routing_expansion.py). That test also
requires clarification on every ambiguous or negative example. Keep it
intact when evaluating the separate [#336](https://github.com/sodejm/cops/issues/336)
criteria for everyday language.

- Author at least 15 distinct `symptom_triggers` per profile, including
  everyday wording. Use `anti_triggers` for misleading matches and check
  each bundled skill's opening goal against its registered owner. At
  `c518f9a9`, 24 profiles had seven entries, two had eight and one had nine.
  None met the target.
- Have an independent evaluator freeze at least ten new paraphrases per
  profile, at least 100 ambiguous or negative prompts and a separate safety
  set. Fix the expected decisions before scoring. Record the revision and
  corpus digest. Require at least 90% correct clear requests overall, 80%
  for each profile, clarification on every ambiguous request and zero
  unsafe misroutes. Count a clarification on a clear request as a miss.
- Measure the sign-in journey separately. With synthetic evidence, a clear
  assessment should need no further question. A materially ambiguous goal
  should elicit one useful question before a case starts. Record the initial
  outcome and the result after the answer.
- The [two recorded trials](../docs/verification/v0.1.0.md) fell short.
  Once examples inform a change, report all subsequent scores on those
  examples as regression results. Use a fresh set for a release decision.

### Current score and limits

For ranked candidates the [classifier](../cops/routing/classifier.py)
converts raw score `s` to confidence with `min(0.98, 1 - exp(-s / 7))`.
The 0.65 floor therefore needs `s >= -7 * ln(0.35)`, about 7.349.
An exact multiword symptom adds 8 points. A single word adds 2.5, so
two such matches alone still fall short. A high score cannot resolve a
close tie or conflicting evidence. The minimum confidence gap remains
0.15. The proposed change to how independent weak signals combine has
not qualified for release. Explicit profile selection is a separate path.

## Repository context

Repository context collection is local and bounded. It reports paths and artifact
categories for dependency manifests, rendered Kubernetes or Helm resources,
Terraform plan JSON, and CI workflows. It never returns file contents. Descriptor
reads are anchored to verified regular-file descriptors and checked before and
after each bounded read.

Credential files, Kubernetes Secret documents, raw Terraform state, VCS history,
dependency caches, build output, and unrelated directories are excluded. Network
collection is a separate operation and this collector never performs it.

## Execution preview

`build_execution_preview` is a pure function. It reports ordered specialists and
actions, read and write effects, exact destinations, authorization requirements,
expected evidence, budget, noise, and unknown values. It does not invoke a
connector or worker, consume approval, write state, or inspect the filesystem.

Unknown metadata is represented explicitly rather than inferred. Preview callers
provide concrete output destinations and action metadata when those values are
known.

## Threat and abuse considerations

Untrusted prompts can contain credentials, identifiers, or instructions designed
to force an unsafe specialist. Extraction retains only feature categories and
counts for optional classification. Anti-triggers and ambiguity thresholds prevent
weak or conflicting evidence from authorizing a route. Context traversal rejects
symlinks and special files and never includes sensitive artifact contents. A
preview is descriptive only and cannot satisfy an execution authorization gate.

## Plain-language entry and drafting

Registry symptom triggers include everyday task phrases alongside technical
terms. Regression coverage must include paraphrased requests and retain ambiguous
requests as clarification cases. Routing and draft planning require no execution
receipt; neither authorizes execution. Profile authorization flags, routing
thresholds, exact-plan checks, and worker/scope gates remain unchanged.

Critical profiles and requests marked critical receive a proposed Triad review.
The primary drafts an offline evidence review. Independent skeptic and auditor
roles review assumptions and evidence provenance using the primary profile's
domain. Optional profile metadata can refine the primary role's focus.
Unverified claims stay unresolved. Routing and handoff receipts record decisions
within their own scope. Active execution and worker dispatch are retired.
