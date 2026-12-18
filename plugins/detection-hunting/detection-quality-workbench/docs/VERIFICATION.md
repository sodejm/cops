# COPS Detection Quality & Regression Workbench: end-to-end verification

## Scope and prerequisites

Qualify offline rule validation, labeled-fixture evaluation, quality findings, and regression reporting. The local reference evaluator does not execute production KQL/SPL or establish production detection rates.

Use a trusted repository checkout, Python 3.14 or newer, pytest, and the prerequisites
in [the package README](../README.md). Run the commands from the repository root
in Bash (Git Bash on Windows). Record actual tool/host versions and input digests.
Use only synthetic or authorized sanitized inputs; keep output evidence private.

## Baseline checks

```bash
python3 -m cops info detection-quality-workbench
python3 -m cops demo detection-quality-workbench
python3 -m cops check detection-quality-workbench
```

Confirm discovery, inspect the demo result, and retain the complete package-gate
output. A passing gate does not substitute for the manual comparisons below.

## End-to-end exercise

Use a new private directory outside the checkout. Keep the paired JSON
basenames intact. The default demo discards its reports, so copy both input
directories and specify where to retain the results.

```bash
P=plugins/detection-hunting/detection-quality-workbench
DQ_RUN=$(mktemp -d) || exit 1
cp -R "$P/rules" "$P/fixtures" "$DQ_RUN/" || exit 1

record_detection_quality_inputs() {
  python3 -c 'import hashlib, pathlib, sys
for name in sys.argv[1:]:
    path = pathlib.Path(name)
    print(hashlib.sha256(path.read_bytes()).hexdigest(), path.parent.name, path.name)' \
    "$DQ_RUN"/rules/*.json "$DQ_RUN"/fixtures/*.json
}
record_detection_quality_inputs > "$DQ_RUN/inputs.sha256"

verify_detection_quality_copy() {
  python3 "$P/scripts/run_demo.py" \
    --rules-dir "$DQ_RUN/rules" \
    --fixtures-dir "$DQ_RUN/fixtures" \
    --out-dir "$DQ_RUN/reports"
}
```

Check that `$DQ_RUN/inputs.sha256` lists the four copied input files.
Independently count the labeled matches, non-matches and missing-field
cases for each pair. Check each suite's `target_rule_id` against its rule.

```bash
verify_detection_quality_copy
```

Expect exit 0. Inspect `$DQ_RUN/reports/playback-summary.json` for
`status` equal to `passed`, `rerun_equivalent` equal to `true` and both rules.
Open each listed JSON and Markdown report. Reconcile every `case_id` with
the input and compare the rule findings and counts.

| Bundled suite | Evaluated / total | True positives | True negatives | Schema errors |
| --- | --- | --- | --- | --- |
| Sentinel KQL | 9/11 | 4 | 5 | 2 |
| Splunk SPL | 6/7 | 3 | 3 | 1 |

Expect zero false positives and zero false negatives across the 15 evaluated
cases. The other three cases must remain visible as `missing_field_error`.
Check Sentinel's `CASE-BND-MISSING-FIELD` and `CASE-BND-NULL-IP` and Splunk's
`CASE-SPL-BND-MISSING`. Use the fixture's `evaluation_time` for the Sentinel
window. `CASE-WINDOW-LOWER-BOUND` matches and `CASE-WINDOW-OUTSIDE` does
not. `CASE-DUPLICATE-EVENT` contains two events but counts as one positive
case.

Repeat with an approved sanitized labeled set in a separate private directory.
Use independently prepared expectations for that set. Include at least one
positive, one negative and one missing-field case per rule, as required by
the playback script. Record this step as blocked if the input or expected
results are unavailable.

## Acceptance criteria

- Every intended rule and fixture pair is evaluated, with no skipped case hidden by a suite summary.
- Observed matches, false positives/negatives, and rule findings match the independent labels, including boundary events and duplicates.
- Package tests exercise malformed rules, field/schema gaps, time boundaries, and regressions. Missing evidence remains explicit.
- Reports distinguish reference evaluation from engine execution and do not invent production precision, recall, or deployment success.

Compare observed results with an independently prepared expected answer. Record
each criterion separately; identify failures, unperformed steps, and blockers.

## Failure and recovery

Preserve the successful reports before reusing the output directory. Make
each change below separately in the **copied** Sentinel fixture only.

```bash
cp -R "$DQ_RUN/reports" "$DQ_RUN/baseline"
DQ_FILE=RULE-KQL-ENTRA-ANOMALOUS-SIGNIN.json
```

| Change in `$DQ_RUN/fixtures/$DQ_FILE` | Expected diagnostic |
| --- | --- |
| Remove the final closing brace | `Malformed JSON in fixture suite` |
| Give the second case the first case's ID | `duplicate case IDs` |
| Set `target_rule_id` to `RULE-OTHER` | `Fixture suite targets 'RULE-OTHER'` |
| Change `expected_match` for `CASE-POS-01` from `true` to `false` | `unexpected fixture regression` |

After each change, run `verify_detection_quality_copy` again. Require exit 2,
the listed diagnostic without a traceback and **no** `playback-summary.json`
in `$DQ_RUN/reports`. Individual reports left from a prior run cannot establish
success. Save the diagnostic, then restore the fixture and rerun before
trying the next change.

```bash
cp "$P/fixtures/$DQ_FILE" "$DQ_RUN/fixtures/$DQ_FILE"
record_detection_quality_inputs | diff "$DQ_RUN/inputs.sha256" -
verify_detection_quality_copy
diff -r "$DQ_RUN/baseline" "$DQ_RUN/reports"
diff -r "$P/rules" "$DQ_RUN/rules"
diff -r "$P/fixtures" "$DQ_RUN/fixtures"
```

Expect exit 0 and no differences in input digests or reports after every
restoration. Preserve the evidence privately and remove the
temporary copies. Confirm no rule deployment or provider call occurred.
Run the playback tests, including the socket-blocked supplied-input check.

```bash
python3 -m pytest -q "$P/tests/test_detection_quality_playback.py"
```

Repeat the complete exercise in a fresh environment with a second operator.
Retain the repeat record and compare semantic results, input digests, and
deterministic artifact digests. Explain expected timestamp/metadata differences.

## Host exercise

Install the documented adapter/export in each advertised host/OS using a clean
profile. Invoke **detection-quality-review** through that host's documented skill/agent mechanism.
Supply the same synthetic input and a private output destination with this task:

> Evaluate these offline rules against their labeled fixtures. Reconcile each expected match and regression, report schema/time-window limits, and suggest evidence-backed improvements. Do not deploy rules or infer production metrics.

Check discovery, referenced-file/script resolution, output against the CLI and
independent oracle, refusal/uncertainty behavior, and test-installation cleanup.
Record unavailable hosts as blocked and failed installation/invocation as failed.
The host exercise itself supplies no live-service or offensive-action authority.

## Record and promote

### v0.1.0 supplied-artifact qualification

In a private copy, remove `IPAddress` from the synthetic event in `CASE-POS-01`
without changing its expected match. Repeat with a null required field in a
matching SPL case and a missing field in a matching boundary case. For each
trial, start with a successful playback, then rerun in the same directory.
Require exit 2 and no `playback-summary.json`. Check that `test-suite` exits 1
and marks the rule `REVIEW`. Use `evaluate --json` on the affected pair
to confirm `missing_field_error` for that case.
Restore the copy and compare the new passing summary to the original.

The repository exercise qualifies the supplied-local-artifact path when copied
rule and fixture directories pass the playback, malformed and misbound inputs
fail cleanly, stale anchored events remain non-matches, and a socket-blocked
test run completes. This is evidence for the offline workflow, not for native
SIEM execution or production detection rates.

Keep the plugin at beta until the fresh-environment second-operator run, each
advertised host exercise, and independent review below are accepted. A local
demo, package validation, or focused test pass alone does not meet those stable
status gates.

Follow [the shared qualification and status-update guide](https://sodejm.github.io/cops/plugin-verification.html)
to save a sanitized run record, apply every intervening maturity gate, and request
independent review. After acceptance, update package.json maturity and all public
status labels together, link the accepted record here and in the README, and run
the repository checks. Keep unsupported integrations and remaining gaps explicit.
No status changes automatically when these commands finish.
