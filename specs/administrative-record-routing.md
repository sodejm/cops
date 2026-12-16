# Advisory routing for supplied records

A short request can identify an advisor by asking for a comparison of
two supplied records, a summary grouped by an administrative field or a
decision about a missing or inconsistent entry. A report may also
summarize ownership, approvals or coverage from the supplied paperwork.
“Report” and “group” can directly request a review by field. The request
must name the subject of the records being reviewed. A source can come
first, as in “From the attached API review notes, report the missing
approvals.” An entry can also name the subject and its source, as in
“Which network zones on the attached sheet have no reviewer?” Topic
words in background material, filenames or a different task are
insufficient. A question about whether records agree counts as a
comparison. Merely listing two records to review does not.

A question can ask who signed a record, whether a row has a required
field or which sections cover the requirements in a signed agreement.
For example, “Which sections of our API guide cover the approved terms?”
identifies the guide as the subject. The terms supply a neutral reference.
A different specialist's document as the reference, an instruction to
edit the record or a bare question about who signed something earns no
credit from this rule.

The supported subjects are Active Directory, API documentation,
application patches, cloud policies, test logs, operating system baselines,
Kubernetes, network policies, redacted remediation records, artifact
provenance, threat briefings and certificate schedules. See the
[advisory routing contract](routing-context-preview.md) for scoring.

For example, “Which dates are missing from our API register?” identifies
an administrative question. “Should I install a new file for this API?”
and “Check the grammar of our API register” leave this recommendation
unassigned. Quoted, withdrawn and competing requests get no extra score
from this rule. Unrecognized wording falls back to ordinary routing.

The existing registry opt-in, single credit per owner, confidence and
lead requirements, clarification and optional classifier rules still
apply. A recommendation only identifies an advisor. It grants no access,
opens no records and authorizes no further action.
