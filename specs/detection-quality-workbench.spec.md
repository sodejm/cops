# Detection Quality & Regression Workbench Specification

## Goal and evidence boundary

The workbench evaluates versioned KQL and SPL rule contracts against labeled,
synthetic fixture cases. It reports static dependencies, per-case outcomes, and
precision and recall over evaluable cases. It does not parse, compile, or run KQL
or SPL in a native provider engine and does not establish production alert rates.

## Inputs and result contract

- Every rule document has a matching fixture document with the same basename.
- A fixture suite contains at least one case; an empty suite is invalid.
- Cases declare an expected match or schema error. Missing required fields must
  produce a `missing_field_error`, rather than silently becoming a benign result.
- JSON reports use `cops.detection-quality-report/v2` and preserve the rule,
  static analysis, metrics, and case results. Markdown reports are derived review
  views of those JSON results.
- A test-suite command rejects empty rule directories, empty fixture directories,
  and unmatched rule or fixture basenames.

## Offline playback contract

`python3 -m cops demo detection-quality-workbench` invokes the package playback
runner. By default, it creates a mode-`0700` temporary output directory;
`scripts/run_demo.py --out-dir <directory>` retains the same artifacts in an
operator-selected private directory.

The playback must:

1. Discover the exact packaged rule and fixture pairs and reject an empty,
   missing, extra, or mismatched set.
2. Evaluate every pair and require each platform to exercise a true positive,
   true negative, and schema-error path, including an actual
   `missing_field_error`.
3. Require zero false positives and zero false negatives. Reject any
   `missing_field_error` on an expected match regardless of case category.
   Keep the schema error separate from false negatives. The direct suite
   must flag that rule for review.
4. Write and parse versioned JSON reports, require nonempty paired Markdown
   reports, and write `cops.detection-quality-playback/v1`
   `playback-summary.json`.
5. Repeat evaluation and require an equivalent result.

Missing or malformed inputs, missing required behavior, false positives or false
negatives, missing or empty reports, and rerun differences must exit nonzero.
Partial output is diagnostic evidence; after correction, rerun the complete
command.

## Acceptance evidence

- `tests/test_detection_quality_playback.py` covers the successful packaged
  workflow, intermediate and final artifacts, deterministic reruns, and a missing
  fixture failure.
- Package unit tests cover evaluator outcomes, schema errors, and command behavior.
- `python3 -m cops check detection-quality-workbench` runs package validation.

The playback validates offline reference predicates and report contracts. Native
KQL and SPL syntax, planner behavior, workspace or index schemas, provider
authentication, and production execution require separate authorized integration
evidence.

## Single-rule report

The installed `evaluate` example resolves the launcher from the project root
in each client layout. With one authorized rule and matching suite, the default
output is Markdown and `--json` selects JSON. Without `--output` the full report
goes to standard output. With `--output`, create a new file exclusively and
print the path and fixture totals only after the write succeeds. Preserve
existing reports and input files, return exit code 2 for a destination
conflict and omit the success receipt. Missing required fields count as
schema errors. Report unavailable precision and recall without estimating
them from the remaining rows.

## Supplied rule playback

Each input must be a UTF-8 JSON object. A suite must name the evaluated rule
and give each case a distinct identifier. Invalidate the previous playback
summary before reading the files. A failed playback must leave no success
summary even if individual reports remain from an earlier run.

## One-request fixture review

A plain-language request for bundled Detection Quality fixtures selects the
registered Detection Engineer and detection-quality-review skill. The operator
can preview the same choice through the specialist router. The execution entry
point accepts a positive request for the two packaged suites. An ambiguous
request such as “Check these detections” asks one question about using both
bundled suites or the operator’s own rule data. A reply naming both packaged
examples starts the same review when supplied alongside the original request.
Single-platform, external-input, negated or compound replies leave the
evaluators unstarted. The compact CLI shows both `--reply` choices, announces
the interpretation and first step before evaluation, and keeps the specialist,
workbench and skill IDs in the optional JSON result.

Each evaluated suite is accepted separately after its rule identity, labeled
cases and report are verified. Resume uses the original registered selection
and input fingerprint, revalidates accepted evidence and evaluates only pending
suites. A verified result accounts for every case and names the gaps and missing
telemetry. Verification concerns the completeness of the review, including
unfavorable findings.

In a trusted COPS workspace, Copilot chat accepts the original operator request
through one COPS tool. The tool uses the CLI’s selection and accepts the
original request with a verbatim `reply` after the scope question. Acceptance
returns a plain-language interpretation, the first step and an opaque run ID
before starting the evaluators. Copilot continues automatically, reports
the verified fixture gaps, and can resume the same run using its chat history.
Only a completed suite with a valid receipt may be reused. If the conversation
does not identify a unique run, the agent asks which review to resume.

## Combined local review

A bundled `ask` review identifies every case by rule, case ID and observed
outcome. Match and nonmatch totals exclude missing-field errors. Resuming
an accepted review preserves its case outcomes.
