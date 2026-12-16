# Local exposure triage evidence

The v0.1.0 Exposure Triage Workbench reads a local, operator-supplied JSON
bundle. It makes no remote requests. A priority reflects the supplied asset,
component, advisory, and reachability records; it is not proof of exploitability
or complete inventory coverage.

For version comparison, the evaluator accepts dotted numeric installed versions
and affected-range clauses with `<`, `<=`, `>`, `>=`, or `==`, joined by commas.
A bare dotted numeric clause also denotes equality.
An unsupported or incomplete clause, or an unsupported installed version, must
produce `unknown_version` and an investigation item. The evaluator must not
silently discard a clause and confirm a vulnerability.

The intake must reject non-JSON-boolean values for known exploitation, asset
internet exposure, and reachability control status. In particular, a string
`"false"` must not be interpreted as true. Arrays that are present must contain
objects. The command's `validate` operation checks these selected constraints;
it does not establish full schema conformance or evidence completeness.

The existing synthetic playback must keep its seven review items and tier
counts. A new local report must remain private on POSIX and must not replace an
existing path.
