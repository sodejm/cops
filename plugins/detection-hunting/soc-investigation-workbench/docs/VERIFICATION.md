# COPS SOC Investigation Workbench: end-to-end verification

## Scope and prerequisites

Verify offline intake, case progression, result imports, review and evidence
handoff. The exercises use local synthetic files. They cannot establish that a
Sentinel, Splunk or Microsoft 365 integration works.

Use a trusted repository checkout, Python 3.14 or newer, and the prerequisites
in [the package README](../README.md). Run the commands from the repository root
in Bash (Git Bash on Windows). Record actual tool/host versions and input digests.
Use a fresh shell with the checkout's test dependencies. Keep output private.
The legacy intake and handoff retain source summaries, including synthetic email
and IP addresses. Treat even the Markdown as case data.

## Baseline checks

```bash
python3 -m cops info soc-investigation-workbench
python3 -m cops demo soc-investigation-workbench
python3 -m cops check soc-investigation-workbench
```

Confirm discovery, inspect the demo result, and retain the complete package-gate
output. A passing gate does not substitute for the manual comparisons below.

## End-to-end exercise

### Follow one intake through review

Run these blocks in order. Stop if a command fails unexpectedly. Use an
owner-only directory or equivalent private access controls on your platform.

```bash
umask 077
P=plugins/detection-hunting/soc-investigation-workbench
COPS_SOC_RUN=$(mktemp -d) || exit 1
printf 'Private run directory %s\n' "$COPS_SOC_RUN"
python3 "$P/scripts/investigate.py" intake \
  --case-id incident-402 --tenant tenant-a --workspace workspace-a \
  --start 2026-01-01T00:00:00Z --end 2026-01-02T00:00:00Z \
  --sources sentinel:"$P/examples/intake/sentinel-incidents.json" \
  splunk:"$P/examples/intake/splunk-events.json" \
  entra:"$P/examples/intake/entra-signins.json" \
  --out "$COPS_SOC_RUN/intake.json"
python3 "$P/scripts/investigate.py" next "$COPS_SOC_RUN/intake.json"
python3 "$P/scripts/investigate.py" handoff "$COPS_SOC_RUN/intake.json" --step signin-triage
```

Check `incident-402`, `tenant-a`, `workspace-a` and the exact UTC window above.
Expect six observations without assessments. Count input rows from zero, using
the `results` array for Splunk. All events occurred on **2026-01-01**.

| Evidence | Source | Row | UTC |
| --- | --- | ---: | --- |
| ev-01 | entra-export | 0 | 04:11:30 |
| ev-02 | sentinel-export | 1 | 04:12:00 |
| ev-03 | entra-export | 1 | 04:14:00 |
| ev-04 | sentinel-export | 0 | 04:15:00 |
| ev-05 | splunk-export | 0 | 04:18:00 |
| ev-06 | splunk-export | 1 | 05:00:00 |

The first proposal should be `signin-triage`. Check the request scope in
`handoff`. This prepares a request without executing it. Its snapshot identifies
bundled vendor files. Use the **intake receipt** for the initial case hash.

```bash
python3 "$P/scripts/investigate.py" import "$COPS_SOC_RUN/intake.json" \
  "$P/examples/intake-signin-review.json" --out "$COPS_SOC_RUN/linked.json"
python3 "$P/scripts/investigate.py" report "$COPS_SOC_RUN/linked.json" > "$COPS_SOC_RUN/linked-report.json"
python3 "$P/scripts/investigate.py" export-handoff "$COPS_SOC_RUN/linked.json" --out-dir "$COPS_SOC_RUN/review"
```

- Compare the review fixture's evidence with the first intake observation,
  including `record_ref`. The partial, inconclusive `review-402` reuses `ev-01`.
  Expect no new evidence IDs and no change to any of the six observations.
- The import creates a new snapshot. Match its `snapshot_hash` and case ID
  against `linked-report.json`, `review/handoff.json` and `review/handoff.md`.
  Match the report's six evidence edges to the exported timeline. Retain the
  source case for record references omitted from the timeline.
- The tests below recompute each `record_ref` from the source filename, row
  index and row contents. They also check the review's `input_hash` and both
  case hashes using canonical JSON. Record file SHA-256 values separately.

### Check an independent mailbox gap

Start from `examples/case.json`. This is `case-example`, a separate case with
its own evidence. Never import these results into `incident-402`.
Use the private directory created above. Stop on any failure. The subshell
refuses to truncate an existing mailbox report.

```bash
(
set -o noclobber
python3 "$P/scripts/investigate.py" next "$P/examples/case.json" &&
python3 "$P/scripts/investigate.py" import "$P/examples/case.json" "$P/examples/signin-result.json" --out "$COPS_SOC_RUN/case-01.json" &&
python3 "$P/scripts/investigate.py" import "$COPS_SOC_RUN/case-01.json" "$P/examples/consent-result.json" --out "$COPS_SOC_RUN/case-02.json" &&
python3 "$P/scripts/investigate.py" import "$COPS_SOC_RUN/case-02.json" "$P/examples/mailbox-gap.json" --out "$COPS_SOC_RUN/case-03.json" &&
python3 "$P/scripts/investigate.py" report "$COPS_SOC_RUN/case-03.json" > "$COPS_SOC_RUN/mailbox-report.json" &&
python3 "$P/scripts/investigate.py" export-handoff "$COPS_SOC_RUN/case-03.json" --out-dir "$COPS_SOC_RUN/handoff" &&
python3 "$P/scripts/m365-offline-demo.py"
) || exit 1
```

Expect `result-signin` and `result-consent` to have complete coverage and one
supporting reference each. In `case-03.json`, `result-mailbox` has unavailable
coverage, an unavailable outcome and no evidence. Check that the report and
`handoff/` preserve the gap and identify the final `case-example` snapshot.
The M365 demo should report `offline` true and `live_integration` unverified.

Check the saved report against the final snapshot and both handoff formats.
Stop if any identity, content hash or coverage check fails.

```bash
python3 - "$COPS_SOC_RUN" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

run = Path(sys.argv[1])
case = json.loads((run / "case-03.json").read_bytes())
report = json.loads((run / "mailbox-report.json").read_bytes())
handoff = json.loads((run / "handoff/handoff.json").read_bytes())
text = (run / "handoff/handoff.md").read_text(encoding="utf-8")
canonical = json.dumps(case, sort_keys=True, separators=(",", ":")).encode()
digest = hashlib.sha256(canonical).hexdigest()
if not case["id"] == report["case_id"] == handoff["case_id"] == "case-example":
    raise SystemExit("Wrong case")
if not report["snapshot_hash"] == handoff["snapshot_hash"] == digest:
    raise SystemExit("Snapshot mismatch")
gap = {"step_id": "mailbox", "coverage": "unavailable"}
if report["coverage_gaps"] != [gap] or handoff["coverage_gaps"] != [dict(gap, outcome="unavailable")]:
    raise SystemExit("Mailbox coverage mismatch")
lines = text.splitlines()
case_rows = [row for row in lines if row.startswith("| **Case ID**")]
hash_rows = [row for row in lines if row.startswith("| **Snapshot Hash**")]
if case_rows != ["| **Case ID** | `case-example` |"]:
    raise SystemExit("Markdown case mismatch")
if hash_rows != [f"| **Snapshot Hash** | `{digest}` |"]:
    raise SystemExit("Markdown snapshot mismatch")
table = text.split("| Step ID | Outcome | Coverage Level |\n")
if len(table) != 2 or table[1].split("\n\n", 1)[0].splitlines()[1:] != [
    "| `mailbox` | `unavailable` | `unavailable` |"
]:
    raise SystemExit("Markdown mailbox gap mismatch")
print(case["id"], digest)
PY
```

Expect exit 0. Record the printed digest. Read the mailbox line in the
Markdown handoff to confirm it attributes the gap to the right step.
Keep the canonical digest distinct from the hash of the formatted file.

## Versioned local case exercise

Start a third case, `case-a`, from one already-redacted export. Only this
exercise uses case revisions. Keep the same shell and private run directory.

```bash
CASE_DIR="$COPS_SOC_RUN/case"
HANDOFF_DIR="$COPS_SOC_RUN/shift"
REPORT_DIR="$COPS_SOC_RUN/reports"
python3 "$P/scripts/investigate.py" case-start \
  --question "Did account-a have an unusual sign-in this morning?" \
  --entra-export tests/fixtures/soc_case/redacted_entra_conflict.json \
  --case-id case-a \
  --case-dir "$CASE_DIR"
python3 "$P/scripts/investigate.py" case-handoff \
  "$CASE_DIR/case-r0000.json" \
  --template shift-resume/v1 \
  --producing-role soc-analyst \
  --receiving-role incident-reviewer \
  --next-owner review-queue \
  --out-dir "$HANDOFF_DIR"
python3 "$P/scripts/investigate.py" case-report \
  "$CASE_DIR/case-r0000.json" \
  --question "Did account-a have an unusual sign-in this morning?" \
  --disposition "Unresolved pending device evidence" \
  --confidence unknown \
  --confidence-basis "Device coverage is unavailable" \
  --next-action "Review device evidence" \
  --out-dir "$REPORT_DIR"
```

Check the following against the saved JSON and Markdown.

- `case-a` revision 0 covers `tenant-a` and `account-a` from 00:00 through
  12:00 UTC on 2026-12-14. Two sign-ins conflict. Device coverage is unavailable.
  In the saved case, check that `claim-unusual-signin` has status
  `unresolved` and confidence `insufficient`. In the report, the same
  claim has status `contested` because the observations disagree.
  Check that the disposition remains unresolved and
  `report.confidence.level` is `unknown`.
- Match the case receipt's digest to the shift handoff's `case_digest` and
  `report.case.digest`. Check the case ID and revision in both pairs, and
  `review-queue` as the shift owner. The report has its own revision 1.
  The Markdown evidence snapshot must match `report.evidence_snapshot.digest`.
- Inspect `report.redaction.state` for `verified`. Check both views for
  unexpected raw identifiers and confirm that both evidence references survive.
  The synthetic input is already redacted. The tests below also exercise removal
  of sensitive values.

## Acceptance criteria

Run these focused checks with the checkout's test dependencies. They include
the linked CLI exercise, negative controls and packaged skill fixtures.

```bash
python3 -m pytest -q "$P/tests/test_soc_playbook.py" \
  tests/test_soc_intake_handoff.py tests/test_soc_casework.py \
  tests/test_soc_case_reports.py tests/test_soc_ask.py tests/test_soc_single_signin.py \
  tests/test_pack_soc.py::test_installed_soc_default_lifecycle_and_older_followup \
  tests/test_pack_soc.py::test_installed_soc_empty_coverage_survives_resume
```

- Check that copies with tenant or workspace drift, a time outside the window,
  a dangling `ev-99` link or a supporting outcome without proof fail with
  `contract` and exit 2. A refused import must leave no case file.
- For the sign-in question flow, keep the export and output location explicit.
  A restricted time window must pause before opening the export and stay
  restricted until the user explicitly permits the whole file. A one-event
  answer requires exactly one event. Distinguish `input_required` from
  `invalid_local_evidence` and check for no new case on refusal.
- Check all four report views, follow-up on an earlier revision and resume.
  Replay a saved technical v1 report with no template override. Its existing
  bytes must survive. Explicitly select `technical-assessment` in a fresh
  directory for v2. Check hypotheses and open questions while keeping report
  identity, revision, findings and evidence unchanged.

## Failure and recovery

For `incident-402`, repeat the `export-handoff` command targeting `review`.
Expect exit 2 with `input_or_io`. The tests also try an existing regular file
as a destination. Neither refusal may change existing bytes. Retry in a new
directory and expect both comparisons to succeed.

```bash
python3 "$P/scripts/investigate.py" export-handoff "$COPS_SOC_RUN/linked.json" --out-dir "$COPS_SOC_RUN/review-copy"
cmp "$COPS_SOC_RUN/review/handoff.json" "$COPS_SOC_RUN/review-copy/handoff.json"
cmp "$COPS_SOC_RUN/review/handoff.md" "$COPS_SOC_RUN/review-copy/handoff.md"
```

For `case-a`, repeat `case-handoff` and `case-report` exactly. Expect reuse
of the saved pairs. Change only the disposition at the same report revision
and expect refusal. Change only `--next-owner` on the shift transfer and
expect a second content-addressed pair. Check that the earlier pairs and
`case-r0000.json` remain byte-identical.

Record each comparison, output permissions and hashes, network isolation,
failures and unperformed steps. Recheck fixture hashes. Keep only authorized
evidence and a sanitized run record. Verify the printed private path before
removing just that run directory and its contents. Close the temporary shell
to restore the prior file creation mask.

Repeat in a fresh environment with a second operator. For representative data,
obtain approval and a separate expected timeline, references, hypotheses and
gaps before running. Compare the two records, explain differences and keep
vendor validation pending wherever it was unperformed.

## Host exercise

Install the documented adapter/export in each advertised host/OS using a clean
profile. Invoke **soc-investigation-planning and soc-investigation-review** through that host's documented skill/agent mechanism.
Supply the independent mailbox example and a private output destination.

> Continue `case-example` using the three example results. Preserve tenant, workspace, evidence references and the final snapshot hash. Produce an investigation report and handoff, retain the mailbox evidence gap, and propose the next authorized collection step without executing it.

Check discovery, referenced-file/script resolution, output against the CLI and
independent oracle, refusal/uncertainty behavior, and test-installation cleanup.
Record unavailable hosts as blocked and failed installation/invocation as failed.
The host exercise itself supplies no live-service or offensive-action authority.

## v0.1.0 stability qualification

The supplied-local-artifact workflow is locally qualified for intake, bounded
case progression, malicious and benign counterfactuals, insufficient evidence,
review, and handoff export. Focused tests also verify fail-closed malformed and
out-of-window inputs. The public playback completes while Python network audit
events are denied in the parent and spawned interpreters, so this evidence does
not depend on provider access.

Keep the package at **beta** until the complete exercise is repeated by a second
operator in a fresh environment, the advertised host exercises are recorded,
and an independent reviewer accepts the qualification record. Live Sentinel and
Microsoft 365 integrations remain separately unverified and must not be inferred
from the offline result.

## Record and promote

Follow [the shared qualification and status-update guide](https://sodejm.github.io/cops/plugin-verification.html)
to save a sanitized run record, apply every intervening maturity gate, and request
independent review. After acceptance, update package.json maturity and all public
status labels together, link the accepted record here and in the README, and run
the repository checks. Keep unsupported integrations and remaining gaps explicit.
No status changes automatically when these commands finish.
