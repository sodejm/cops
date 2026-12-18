# Versioned SOC case reports

## Purpose

Turn one redacted, immutable SOC case revision into a versioned report record
and deterministic local Markdown or JSON. Report templates change presentation,
not findings. The implementation performs no provider, network, or socket calls.

## Input contract

`investigationwb.reports.build_report` consumes a mapping with schema
`cops.soc-report-input/v1`. It contains a case alias and revision, a case digest,
a bounded tenant/account scope, source coverage, opaque observation digests,
claims, and limitations. Raw provider records, query text, credentials, and
direct identifiers are outside the contract.

Source coverage entries identify the source alias, status (`complete`, `partial`,
`stale`, `unavailable`, or `error`), time window, and result count. A complete empty
source is represented by `complete` and a result count of zero; it is never
silently converted into evidence for a negative conclusion. Claim status is
`observation`, `assessment`, `unknown`, or `contested`. Factual claims reference
supporting observation digests; contested claims also reference conflicting
observation digests. Unknown claims carry no claim-level references; source
coverage and opaque observation inventory remain visible without implying a
finding.

The installed review runner and workbench share `case-start`, `case-resume`
and `case-followup`. The automatic brief qualifies a complete zero count by
source and window. A narrower source window is partial. Resume requires the
exact case binding and the report referenced by the shift transfer. The
installed lifecycle and coverage tests in `tests/test_pack_soc.py` exercise
these commands with a synthetic export and denied network operations.

`cops ask "<sign-in question>" --entra-export <redacted.json> --output <new-directory>`
uses the same `case-start` operation and displays the default brief in the first
response. It saves the case revision, report, and lifecycle handoffs in private
local subdirectories. The optional `--case-id` supplies an opaque alias.
Otherwise the command generates one independently of the export and question.
`--json` returns the case-start result with paths to all saved artifacts.
The Entra export and new output directory are required together. Detection
Quality's `--resume` and `--run-dir` options are incompatible with this mode.
A clear request to assess whether the supplied sign-ins look ordinary or
unusual starts the local review directly. An observation alone is insufficient.
With both file options, a first request can state that the supplied file
contains the complete set and ask directly about unusual activity without
repeating “sign-ins”. A file description alone, another subject, quoted
instructions, a condition or a withdrawal cannot supply this authorization.
This shorthand does not resolve an earlier scope question.
Background about the source, handoff audience or an unusual event can
accompany an explicit request without narrowing it.

If the scope is unclear, ask one question that distinguishes the entire export
from the requested subset, such as an account group, device, time range or
outcome. For an unresolved choice about whether to include a named group,
offer the entire export or a review excluding that group. When choosing
between successes and failures, offer the entire export and each named
outcome separately. A request can describe unsettled scope separately from
its assessment request. Ask about the relevant event, account population,
shift, time boundary, event marker or outcome before starting the review. A
quoted record selector attributed to a request or handoff leaves scope
unresolved. The same applies if the notes suggest flagged or selected rows,
or the requester was never told which record to assess. Receipt of a complete
file does not settle either choice. Quoted directions cannot authorize a review.
Apart from the reported selectors above, a recognized quotation in the
request or reply requires a new request. Keep the export closed even for an
unfinished quote or a restriction such as "only yesterday" that omits the
word "sign-ins". Apostrophes in contractions and possessives are allowed.

If the requested assessment is unclear, ask what to assess in the supplied sign-ins.
Leave the export unopened and the output directory absent. Repeat the request
and file options with `--reply` to explicitly choose a whole-file assessment.
A mention of the complete file, conditional permission, a competing choice
or a restricted reply cannot broaden the review. An explicit choice of the
complete supplied export can carry forward the established assessment, including
one proposed in the scope question for an affirmative sign-in review request.
A polite whole-file instruction can refer back to that assessment. The words
“for the assessment” alone establish neither the goal nor the scope.
A part of the day, a shift boundary or a selected hour also narrows the
review. A missing timestamp does not grant permission to read every row.
An explicit whole-file answer may include the previously discussed period
or group. A condition on permission to review still requires a new request.
Walking through a supplied export describes how to read the records. A time
limit on those records still requires clarification. Asking to highlight
events that do not look ordinary describes the findings. An instruction to
keep the file closed or a withdrawal on either turn stops the review.

After a location question, “Everyone, please” alone leaves the file
closed. “Everyone, please. Look through the whole sign-in file now for
unusual activity” selects the entire export. A reply that still limits
the review to a time, person or location cannot start the full review.

An operator can ask for a complete assessment directly, including
“I need the full login export reviewed for suspicious activity.”
A request for instructions, a quotation of a past request or “Ask me
first” does not authorize reading the file. Check for restrictions
even after phrases such as “from first to last” on either turn.

A request to judge whether the same sign-ins look routine or unusual names
two possible findings. It still has one objective. If the operator asks
to choose between the complete export and one period before opening it,
ask for that choice without reading. A reply can select the full file and
state the comparison separately. A comparison alone cannot broaden a
subset. A separate permission limit, wait or request to consult someone
survives both turns.
A paired answer must contrast routine and unusual findings, in either
order. Synonyms alone do not resolve the question. A direct question
about a single finding still counts as a goal.

Uncertainty about whether any, some or all sign-ins look unusual can
explain a request to review the lot. It cannot authorize a review by
itself. Doubt about whether a review is allowed or should take place,
a refusal and a request to wait each keep the file closed on both turns.

A reply to an objective question must establish the assessment. For an
unresolved time or account choice, the full period or every account in that
export can resolve the scope. The reply can include the named cohort or
outcome if it also explicitly selects the whole export. If the sole choice
is whether to include accounts outside a named group, an answer selecting
that group and every other account in the same export resolves the choice.
For a device or outcome choice, ask about the records in question. A reply
may declare every record in the supplied file in scope and repeat the
assessment. A statement removing a time limit can accompany a whole-file
request. Removing a limit alone leaves the choice unresolved. A different task, a
bare affirmation or the inclusion of another subset leaves the export unopened.
A one-event reply must name a single sign-in in the supplied file and pass
the one-record check. The command does no filtering.
For a narrower review, supply a file limited to the intended records.

A request for all sign-ins within a named group, location or time
window can still select a subset. If the CLI recognizes the limit, it
leaves the file closed and asks whether to review the entire export.
Repeating the limit in the reply leaves the file closed. A separate
statement about where someone works can be incidental. For example,
“We work near the office” leaves an explicit full-file request intact.
A withdrawal or pause on either turn stops the review. A recognized example,
quoted assessment, postponement or pending permission requires a new
request. The command must leave the export unopened, write nothing and
omit the scope reply prompt. A scope answer about one or all records cannot
override that stop. A description of example records, a past incident or
granted permission may accompany a real request. Treat any unresolved
record limit separately.

When the requester expresses uncertainty, require a recognizable record
choice before offering a scope reply. A second clause can share its subject
with the first (“I have the export but haven’t decided”). For an explicit
choice between two options, both must describe records and at least one
must describe a subset. A choice between morning entries and the whole
file can be clarified. A choice between morning entries and waiting
requires a fresh request. A question about another subject or about how
to word a request does not authorize an assessment of an attached file.

Use the same initial-request check before offering a question and
before accepting either a one-event or a whole-file reply. Recognized
deferrals, questions about the file format and requests to edit review
instructions return `input_required` without a question or a reply hint.
An explicit but unresolved inclusion question can receive a scope
question. Check intent before inspecting the file in either path.
This English-language heuristic cannot verify access rights. An operator
must have permission for the full supplied export.

Distinguish the records to inspect from the findings to report. Asking
where unusual activity appears in the whole file can request an assessment.
An account, group or day that limits the records still restricts “every
sign-in”. A choice between two record sets can invite a question about
scope. A choice between reading the records and waiting for permission
requires a new request. Apply this rule in either clause order and before
any file access. The CLI cannot enforce a per-record access policy.

When the user still needs to confirm dates, the CLI asks whether the
whole export is in scope. A bare agreement leaves the file closed. A
clear choice of the whole export can resolve that question. If permission
is also pending, the CLI requires a fresh request even after the user
selects all records. A statement that the dates have already been
confirmed does not block a clear request to review the entire export.

Treat a request for help with an attached sign-in export as a question
about the goal when the operator gives no assessment objective. Ask what
to check. A bare “yes” or “the whole file” still supplies no objective.
An attachment announcement alone, a quoted request, a condition on
permission or a different task must not enable this reply path.

When the operator is deciding between record groups or time ranges,
ask for a selection before opening the export. Require an explicit
whole-file choice or a new, narrowed file. If permission to proceed is
uncertain, leave the file closed on both turns, even if the request also
contains a record choice. Treat “cannot decide” and “can’t decide” alike.
An introductory “We’ve decided” alone cannot authorize a read. Require
a separate directive covering the supplied export. Reject approval still
owed by a third party on either turn, including “My manager has yet to
permit this.” A simple “OK” before an explicit assessment is compatible
with the directive.

A grant tied to specific records, such as “Permission covers the morning
entries,” or an explicit exclusion of the remaining records, must yield
`input_required` without suggesting a whole-file reply. Neither turn
may read the input or write a report. A full grant followed by a separate
record preference may lead to a scope question. The two clauses may share
a sentence, as in “I have permission to review the entire file, but assess
only the morning sign-ins for unusual activity.” Keep the file closed
until the operator explicitly chooses the whole export or supplies a
narrower file. Treat “You may read the entire file, but assess only the
morning logins” as a restriction on the permitted assessment.

When “access” describes recorded activity, keep it separate from permission
to open the file. For “Review morning sign-ins for unusual account access,”
ask which records to review and wait for an explicit choice. A restriction
such as “you can only read the morning records” or “the rest is private”
requires a new request, even if the operator later selects all records.
The same holds for “permission for the rest is still pending.”

Treat “I’m asking for a read on whether all sign-ins in the export look
unusual” as a direct request. Check the remainder of the request for
conditions, including instructions to consult someone before opening.

When an assessment explicitly asks the operator to choose the entire
file or a time period before opening, ask which records to use. Keep
the file closed on a partial answer or simple acknowledgement. An
explicit whole-file answer may ask whether the sign-ins look ordinary
or unusual. These are possible findings about the same records. Check
the remaining clauses for restrictions on both turns. A request to
consult another person must stay on hold.

A preference can leave the record choice open. For example, “Check
whether the sign-ins look unusual. I prefer Monday, but the entire
file is also an option.” Ask whether to use the entire export or a
time range before reading it. Do not filter the file or assume the
preferred period is authorized. An explicit, unconditional whole-file
reply can resolve the choice. For a narrower review, ask for an export
containing only the approved records.

When the operator repeats a time range in a preference, compare both
clock endpoints and any stated time zone. Leave the file closed for
a mismatch, a separate instruction to use only one period, a request
for advice only, or a pending decision about permission. A whole-file
reply cannot resolve those conditions. A direct assessment ending in
“and provide advice” still requests a review. That addition gives no
permission on its own and cannot override a separate restriction.
If one instruction says “Only review Tuesday” and another requests
every sign-in, require a new request even when no other day is named.

An unresolved reply
returns guidance on choosing the whole export or supplying a file containing
only the intended records. If the reply points to unavailable notes, an
unknown cutoff or a delivery deadline, the command repeats the original
scope question. A note reporting a cutoff calls for a time choice. A direct
instruction to stop still ends the review. In all unresolved cases, the
export stays closed and the command creates no case.

A request to assess the supplied sign-in history can ask whether the logins
look as expected or warrant follow-up. A stated deadline for the review
does not limit the records. A limit on when the sign-ins occurred still
requires a scope choice. Mentioning a sign-in file while requesting review
of another document does not authorize the sign-in assessment.

## Report record

The validated record has stable report ID, monotonically increasing revision,
template ID/version, case ID/revision/digest, evidence snapshot digest and time
window, source coverage, claim-to-evidence references, limitations, open
questions, next action, and redaction metadata.

The report ID is derived from the case alias and normalized question. Rebuilding
with identical semantic input returns the previous record unchanged. New case
evidence or a revised conclusion creates the next report revision and a stable,
sorted change summary. The previous record remains readable. A follow-up/retest
template exposes the baseline revision and changes. Revised records partition
the current snapshot's references into `evidence_usage.added` and
`evidence_usage.reused` relative to that baseline. Earlier v1 reports without
this partition remain readable and show the original claim references.

Sensitive mapping fields are removed and credential-like values in permitted
text are replaced before validation. Unknown non-sensitive fields, raw evidence,
invalid digests, missing required data, and unsupported template versions are
rejected with bounded errors that do not echo input values.

## Templates and exports

Version 1 provides:

- `investigation-brief` (default): answer, confidence and basis, evidence,
  scope/gaps, unresolved questions, and next action.
- `technical-assessment`: question, scope/method, coverage, findings and
  competing explanations, conflicts, limitations, and recommendations.
- `follow-up-retest`: question, baseline revision, changes, outcome/confidence,
  evidence added or reused, gaps, and next action.
- `shift-case-update`: disposition, changes, open questions, next owner/action,
  and case/evidence references.

Markdown uses fixed headings and ordering. JSON uses sorted keys, compact
separators, ASCII escaping, rejects non-finite numbers, and ends with one newline.
Both formats include the selected template ID/version. Rendering another
template creates a presentation copy and cannot change findings or revision.

## Security boundaries

This feature is a local formatter, not a source-query client, identity resolver,
truth oracle, calibrated confidence model, or authenticity mechanism. Digests
provide stable references, not proof. Analysts remain responsible for source
authorization, accurate aliases, redaction before case construction, and
appropriately narrow conclusions when coverage is partial or unavailable.
