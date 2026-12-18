# COPS Detection Quality & Regression Workbench: end-to-end verification

## Scope and prerequisites

Qualify offline rule validation, labeled-fixture evaluation, quality findings, and regression reporting. The local reference evaluator does not execute production KQL/SPL or establish production detection rates.

Use a trusted repository checkout, Python 3.14 or newer, pytest, and the prerequisites
in [the package README](../README.md). Run the commands from the repository root
in Bash (Git Bash on Windows). Record actual tool/host versions and input digests.
Use only synthetic or authorized sanitized inputs; keep output evidence private.

### Prepare an independent comparison

Before opening the fixture labels or reading the expected counts below,
ask another operator to make an unlabeled copy. They should replace
descriptive case IDs with neutral IDs, withhold expected outcomes and
notes, and keep the mapping private. Review only the rule criteria, event
data and evaluation time. Save your predicted matches, non-matches and
schema errors with reasons and input digests **before** seeing any output.
Then reconcile by ID using the mapping. Record disagreements individually.
If you have already seen the answers, record a replay and arrange a fresh
comparison with an independent reviewer or unseen approved inputs.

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
restoration.

### v0.1.0 supplied-artifact qualification

Keep the restored copy and successful baseline above. Work on **one row
at a time**. Use the first event of each case and keep its positive label.

| Rule | Case | Change |
| --- | --- | --- |
| KQL | `CASE-POS-01` | Remove `IPAddress` |
| SPL | `CASE-SPL-POS-02` | Set `Computer` to JSON `null` |
| SPL | `CASE-SPL-BND-NO-SUPPRESSION` | Remove `User` |

Set `CASE` to the row you want. Start with the first row. Stop on any
unexpected exit or difference. Retain each diagnostic and JSON result
privately before moving on.

```bash
CASE=CASE-POS-01
case "$CASE" in
  CASE-POS-01) RULE=RULE-KQL-ENTRA-ANOMALOUS-SIGNIN ;;
  CASE-SPL-POS-02|CASE-SPL-BND-NO-SUPPRESSION) RULE=RULE-SPL-DEFENDER-POWERSHELL-EXEC ;;
  *) exit 1 ;;
esac
FRESH="$DQ_RUN/fresh-$CASE"
test ! -e "$FRESH" || exit 1
record_detection_quality_inputs | diff "$DQ_RUN/inputs.sha256" - || exit 1
diff -r "$DQ_RUN/baseline" "$DQ_RUN/reports" || exit 1
python3 - "$DQ_RUN/fixtures/$RULE.json" "$CASE" <<'PY' || exit 1
import json
from pathlib import Path
import sys

path, name = Path(sys.argv[1]), sys.argv[2]
fixture = json.loads(path.read_bytes())
case, = (item for item in fixture["cases"] if item["case_id"] == name)
if case["expected_match"] is not True:
    raise SystemExit("Expected a positive case")
event = case["events"][0]
field = {"CASE-POS-01": "IPAddress", "CASE-SPL-POS-02": "Computer",
         "CASE-SPL-BND-NO-SUPPRESSION": "User"}[name]
if event.pop(field) is None:
    raise SystemExit("Expected a populated field")
if field == "Computer":
    event[field] = None
path.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
PY
```

The two playbacks must exit 2 with a missing required fields diagnostic.
The suite must exit 1 with the affected rule marked `REVIEW` and the other
marked `PASS`. The helper below checks each exit code, including under
`set -e`. Inspect the diagnostics too.

```bash
expect_status() {
  local wanted=$1 actual=0
  shift
  "$@" || actual=$?
  printf 'Expected exit %s, got %s\n' "$wanted" "$actual" >&2
  test "$actual" -eq "$wanted" || exit 1
}
run_dq_suite() {
  python3 "$P/detectionquality/cli.py" test-suite \
    --rules-dir "$DQ_RUN/rules" --fixtures-dir "$DQ_RUN/fixtures"
}
expect_status 2 python3 "$P/scripts/run_demo.py" --rules-dir "$DQ_RUN/rules" \
  --fixtures-dir "$DQ_RUN/fixtures" --out-dir "$FRESH"
expect_status 2 verify_detection_quality_copy
test ! -e "$FRESH/playback-summary.json" || exit 1
test ! -e "$DQ_RUN/reports/playback-summary.json" || exit 1
diff -r "$DQ_RUN/baseline/rules" "$DQ_RUN/reports/rules" || exit 1
expect_status 1 run_dq_suite
expect_status 0 python3 "$P/detectionquality/cli.py" evaluate \
  --rule "$DQ_RUN/rules/$RULE.json" --fixtures "$DQ_RUN/fixtures/$RULE.json" --json
```

Check every file under the fresh destination. Expect no reports for the KQL
trial and only the KQL JSON and Markdown reports for either SPL trial.
All four per-rule reports in the reused directory are stale, byte-for-byte
copies of the baseline. Neither destination should have a summary.
In the evaluation JSON, check that this case was expected to match and
did not match, with `missing_field_error`. Compare with the table above.
The affected rule loses one true positive and gains one schema error.
An exit of 0 from `evaluate` says the evaluation completed.

Restore the fixture, verify its original digest and reproduce the successful
suite and all five baseline files before trying the next row.

```bash
cp "$P/fixtures/$RULE.json" "$DQ_RUN/fixtures/$RULE.json" || exit 1
record_detection_quality_inputs | diff "$DQ_RUN/inputs.sha256" - || exit 1
expect_status 0 verify_detection_quality_copy
expect_status 0 run_dq_suite
diff -r "$DQ_RUN/baseline" "$DQ_RUN/reports" || exit 1
```

The installed command examples in the [December record](https://github.com/sodejm/cops/blob/afe9e3a962c6034068ac413b4c5b02928e3a557e/docs/verification/detection-quality-workbench/2026-12-18-8cde0002.md)
used a different set. To compare those receipts, use KQL `CASE-POS-01`
without `IPAddress`, SPL `CASE-SPL-POS-01` with a null `Computer`, and KQL
`CASE-WINDOW-LOWER-BOUND` without `IPAddress`. Record installed command
checks separately from the host exercise below.

Preserve the evidence privately and remove only the temporary copies you
created. Confirm no rule deployment or provider call occurred.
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
