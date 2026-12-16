# SOC Investigation Workbench

SOC Investigation Workbench helps SOC analysts and incident responders build a local, evidence-backed case from exported security records. It preserves competing hypotheses, ranks the next investigative step, creates bounded hunt handoffs, imports immutable observations, and produces reviewable reports. It never queries a live service or assigns an analyst verdict.

## Run the complete playback

Use Python 3.14 or later from the repository root. No tenant credentials or network access are required.

```bash
PYTHON="${PYTHON:-python3.14}"
"$PYTHON" -m cops demo soc-investigation-workbench
```

The public command creates an owner-only temporary workspace and removes it
after the playback. Use the package runner directly when you need to retain the
artifacts:

```bash
PYTHON="${PYTHON:-python3.14}"
PACKAGE=plugins/detection-hunting/soc-investigation-workbench
scratch="$(mktemp -d "${TMPDIR:-/tmp}/cops-soc-playback.XXXXXX")"
chmod 700 "$scratch"
OUT="$scratch/playback"
"$PYTHON" "$PACKAGE/scripts/run_demo.py" --out-dir "$OUT"
cat "$OUT/playback-summary.json"
```

The output directory must not already exist. `mktemp` creates a private parent
while leaving the `playback` child available for the runner. The script creates
that child with owner-only permissions and exercises three cases over the same
synthetic tenant, workspace, entities, and UTC time window. The artifacts remain
under `$OUT` for review. When you no longer need them, optionally remove the
private parent with `rm -rf "$scratch"` in the same shell. The playback covers:

- `malicious`: imports supporting H01 and H10 observations and ends with a supported malicious-activity hypothesis.
- `benign`: imports counterfactual observations that refute malicious activity and support a benign explanation.
- `insufficient_evidence`: imports failed-closed observations, records evidence gaps, revises the pending plan, and leaves both hypotheses unresolved.

Omit `--out-dir` for a transient qualification run. The script creates an owner-only temporary directory, removes it after either success or failure, and returns the three-case assessment as `playback_summary` without reporting its path. Pass an explicit new `--out-dir` when you need to retain and inspect the generated artifacts.

Each path executes intake, validation, next-step selection, hunt handoff, fixture evaluation, immutable evidence import, report generation, and timeline export. Success means the script checked every intermediate and final assertion. The vendored evaluator checks reference fixture semantics; it does not execute Kusto Query Language (KQL) or contact Microsoft Sentinel.

For a guided investigation, see the [malicious-access walkthrough](https://github.com/sodejm/cops/blob/main/docs/investigate-malicious-access.md). For operations and recovery, use the [analyst playbook](docs/PLAYBOOK.md). For package gates and vendor integrity, use the [verification guide](docs/VERIFICATION.md).

## Manual workflow

Start a case from local exports:

```bash
PYTHON="${PYTHON:-python3.14}"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/cops-soc-case.XXXXXX")"
chmod 700 "$scratch"
CASE="$scratch/incident-402.json"
HANDOFF="$scratch/incident-402-h01.json"
"$PYTHON" plugins/detection-hunting/soc-investigation-workbench/scripts/investigate.py intake \
  --case-id incident-402 \
  --tenant tenant-a \
  --workspace workspace-a \
  --start 2026-01-01T00:00:00Z \
  --end 2026-01-02T00:00:00Z \
  --sources sentinel:plugins/detection-hunting/soc-investigation-workbench/examples/intake/sentinel-incidents.json \
            splunk:plugins/detection-hunting/soc-investigation-workbench/examples/intake/splunk-events.json \
            entra:plugins/detection-hunting/soc-investigation-workbench/examples/intake/entra-signins.json \
  --out "$CASE"
"$PYTHON" plugins/detection-hunting/soc-investigation-workbench/scripts/investigate.py validate "$CASE"
"$PYTHON" plugins/detection-hunting/soc-investigation-workbench/scripts/investigate.py next "$CASE"
"$PYTHON" plugins/detection-hunting/soc-investigation-workbench/scripts/investigate.py handoff \
  "$CASE" --step signin-triage > "$HANDOFF"
```

The case and handoff remain in `$scratch` for review. When you no longer need
them, optionally remove the private workspace with `rm -rf "$scratch"` in the
same shell.

The initial evidence is deliberately unassessed. Source severity, risk labels, error codes, and successful actions are observations; an analyst must supply a reasoned assessment after reviewing relevant evidence. Empty or failed evidence cannot establish a benign outcome.

The H01 sign-in handoff carries the account and IP context. The independent H10 consent handoff carries the account and application context. Query aliases supply investigation context and do not promise server-side entity filtering.

## Immutable offline case revisions

The first local-only case slice accepts one ordinary investigation question and
one already-redacted Entra export. The export uses opaque tenant, account, device,
and location aliases. Unknown fields fail closed; raw provider records and the
question text are not written to the case.

```bash
PYTHON="${PYTHON:-python3.14}"
PACKAGE=plugins/detection-hunting/soc-investigation-workbench
CASE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cops-soc-revisions.XXXXXX")"
HANDOFF_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cops-soc-handoffs.XXXXXX")"
REPORT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cops-soc-reports.XXXXXX")"
"$PYTHON" "$PACKAGE/scripts/investigate.py" case-start \
  --question "Did account-a have an unusual sign-in this morning?" \
  --entra-export tests/fixtures/soc_case/redacted_entra_conflict.json \
  --case-id case-a \
  --case-dir "$CASE_DIR"
"$PYTHON" "$PACKAGE/scripts/investigate.py" case-handoff \
  "$CASE_DIR/case-r0000.json" \
  --template shift-resume/v1 \
  --producing-role soc-analyst \
  --receiving-role incident-reviewer \
  --next-owner review-queue \
  --out-dir "$HANDOFF_DIR"
"$PYTHON" "$PACKAGE/scripts/investigate.py" case-report \
  "$CASE_DIR/case-r0000.json" \
  --question "Did account-a have an unusual sign-in this morning?" \
  --disposition "Unresolved pending device evidence" \
  --confidence unknown \
  --confidence-basis "Device coverage is unavailable" \
  --next-action "Review device evidence" \
  --out-dir "$REPORT_DIR"
```

The first command already returns the default Markdown brief in `answer`.
Show it directly, including the unresolved conflict and missing device coverage.
It uses a fixed sign-in question and a digest of the original ask. Evidence is
preclassified by the supplied export. The local review checks consistency only.
The remaining commands illustrate optional operator-authored transfers and assessments.

Add `--out-dir "$REPORT_DIR" --handoff-dir "$HANDOFF_DIR"` to `case-start` to
save the automatic report and six stage records. Use the JSON paths from
`report_export.paths[0]` and `handoffs[5].paths[0]` as REPORT and SHIFT below.
Use separate export directories for different presentations of one revision.

```bash
"$PYTHON" "$PACKAGE/scripts/investigate.py" case-resume "$CASE_DIR/case-r0000.json" --handoff "$SHIFT" --previous-report "$REPORT"
"$PYTHON" "$PACKAGE/scripts/investigate.py" case-followup "$CASE_DIR/case-r0000.json" --previous-report "$REPORT" --question "What was checked?" --template technical-assessment
```

A transfer from the initial automatic brief can also resume from the case
alone with its shift handoff. Later report revisions require the matching
JSON export. Follow-up reopens the selected report, even when a later revision
exists. The retest view distinguishes added and reused observation references.
Add `--entra-export <new.json> --out-dir "$REPORT_DIR" --template follow-up-retest`
to compare a new same-scope export against the baseline. Use `--scope-changed`
to pause for a confirmed scope and new supplied evidence. Add `--handoff-dir`
with a private directory to record either follow-up route.

Case revision, handoff, and report files are owner-only on POSIX. Exact retries return
the existing version; different content cannot overwrite one. The CLI pauses on a changed
scope. Only the Python API (`casework.change_scope`) creates a linked
interpretation revision with no collected evidence.
The earlier revision remains available and unchanged.

The report input boundary is
`investigationwb.casework.build_report_snapshot(case_revision)`. It returns a
plain `cops.soc-report-input/v1` mapping. Every source coverage entry includes
`source_id`, `status`, `start`, `end`, and `result_count`. A complete zero-result
source is explicit. Partial or unavailable coverage and conflicting evidence
remain visible and cannot substantiate a negative finding. Report code must not
import the case engine's private storage details.

An unresolved sign-in can reflect a gap in coverage even when no observations
conflict. The automatic brief and shift handoff recommend reviewing conflicts
only when the case records conflicting evidence. Otherwise they ask the analyst
to confirm coverage for the account and time window. Saved reports and older
`shift-resume/v1` handoffs retain their original wording. An older handoff can
mention conflicts even if the claim lists none. Check the claim before acting.

`case-report` writes matching JSON and Markdown from one validated case revision.
New technical assessments use `technical-assessment` version 2. The
`investigation-brief`, `follow-up-retest` and `shift-case-update` templates
use version 1. The analyst supplies a disposition, confidence and basis,
and next action. The export
preserves coverage gaps and unresolved claims. Pass the prior JSON export with
`--previous-report` to revise the assessment of that same case revision.
Reuse the question from the earlier JSON report (`report.question`).
To change just the presentation, keep the assessment inputs unchanged and
pass `--template technical-assessment` with a new `--out-dir`. Both formats
keep the same report ID and revision. A different view cannot overwrite the
original files. For the unusual sign-in claim, the technical view lists
expected account use and unexpected sign-in activity as hypotheses. Read the
disposition and open questions to see what the evidence actually establishes.

An archived technical report still renders with version 1 when opened with
`case-followup` without a template override. Select `--template technical-assessment`
to render version 2 from that same record. Use a fresh output directory for
the new view. The original JSON and Markdown pair remains available for replay.

When new evidence changes the case, `case-followup` opens the new revision as
an investigation brief unless you select a template. The files record an
analyst's assessment of supplied local evidence. This workflow makes no remote
query and cannot verify an account.

Versioned handoffs use `cops.soc-handoff/v1` and one named `/v1` template:
`ask-interpretation`, `interpretation-collection`, `collection-analysis`,
`analysis-review`, `review-report`, `shift-resume`, `followup-interpretation`,
or `followup-analysis`. Each artifact binds the exact case ID, revision, digest,
transition, roles, next owner, allowed evidence references, open work, and
limitations. JSON and Markdown views derive from the same validated envelope.
These local contracts do not query Entra, Sentinel, an endpoint, or any other
provider.

## Design and data flow

The workbench treats the case snapshot as the single versioned state object. Commands read one validated snapshot and write a new file; evidence imports preserve content hashes and reject conflicting reuse of an evidence ID. Handoffs carry the case scope and question to another tool without embedding credentials. Reports and exports present recorded observations, assessments, reasons, gaps, and the full timeline.

| Contract or artifact | Purpose | Key fields | Producer | Consumer | Validation | Example |
| --- | --- | --- | --- | --- | --- | --- |
| Case snapshot | Preserve scoped investigation state and competing hypotheses | Case, tenant, workspace, time window, entities, hypotheses, evidence gaps | Intake and subsequent case commands | Every workbench command and analyst | Versioned schema, scope checks, and immutable evidence identifiers | `incident-402` with H01 and H10 pending |
| Hunt handoff | Ask a bounded question using case context | Step ID, hunt ID, scope, entities, question | `next` and `handoff` commands | Vendored hunt evaluator or another approved tool | Hunt and scope compatibility checks | H01 sign-in triage for one account and IP |
| Evidence observation | Import a content-addressed result without assigning a verdict | Evidence ID, source, status, observations, SHA-256 | Fixture evaluator or analyst import | Hypothesis assessment and report generation | Hash verification and conflicting-ID rejection | H10 consent observation supporting malicious activity |
| Report and timeline | Present recorded facts, assessments, gaps, and chronology | Hypothesis status, rationale, evidence references, timeline entries | Reporting commands | Analyst and incident reviewer | Snapshot validation and evidence-reference integrity | Insufficient-evidence report with both hypotheses unresolved |
| Playback summary | Qualify all three synthetic paths | Case outcomes, step counts, artifact paths, assertions | `scripts/run_demo.py` | Maintainer | Semantic assertions for malicious, benign, and failed-closed cases | `malicious` ends with a supported hypothesis |
| Immutable case revision | Preserve one redacted Entra evidence view and its scope history | Case ID, revision links, request digest, scope, coverage, evidence refs, claims | `case-start` and casework API | Analyst and report builder | Exact schema, digest, aliases, scope joins, exclusive local creation | Conflicting sign-ins with unavailable device coverage remain unresolved |
| Versioned lifecycle handoff | Transfer bounded work without raw provider records | Template version, exact case binding, transition, roles, owner, allowed refs, open work | `case-handoff` | Next named role | Template transition, content digest, case/revision binding, owner-only version files | Shift-resume handoff for case revision zero |
| Versioned case report | Present an analyst assessment with coverage and open work | Template version, case binding, disposition, confidence basis, claims, gaps, next action | `case-report` | Analyst and reviewer | Validated snapshot, four templates, immutable JSON and Markdown versions | Unresolved sign-in assessment with missing device evidence |

The Sentinel hunt catalog is a verified vendored snapshot. `vendor-lock.json` records its canonical source path, base revision, file hashes, snapshot hash, and license. Package validation fails closed when the snapshot is absent, modified, or inconsistent with the lock.

## Package validation

```bash
PYTHON="${PYTHON:-python3.14}"
"$PYTHON" plugins/detection-hunting/soc-investigation-workbench/scripts/validate-package.py
"$PYTHON" -m pytest -q tests/step_defs/test_soc_investigation.py
```

The package is offered under the [PolyForm Noncommercial License 1.0.0](LICENSE).
