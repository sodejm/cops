---
layout: documentation
title: "Install the offline defensive skill pack"
---

# Install the offline defensive skill pack

Install the 38 offline defensive skills into a project directory. Prepare the
project before opening a client. See [Harness compatibility](harness-compat.md)
for scope, migration, native evidence and recovery.

```sh
cops harness diff --all --root /absolute/path/to/project
cops harness sync --all --root /absolute/path/to/project
cops harness check --all --root /absolute/path/to/project
```

For one client, the existing installer also works.

```sh
python3.14 -m cops install-skills --client copilot --root /absolute/path/to/project --json
```

The installer reads bundled package assets when installed from a wheel, or the
categorized package sources when run from this checkout. It copies instructions,
Python modules, synthetic fixtures, schemas, and supporting files into the project.
Python 3.14 or later is required to run the installed commands.
The launchers run independently of this checkout. Patch review uses local Git.
Typed certificate and JWT verification uses `cryptography==50.0.2` in the Python
environment running the skill. The TLS demo and metadata checks use the standard
library. Installation writes only to the specified project.

The equivalent standalone module command is available from both the installed
wheel and this checkout:

```sh
python3.14 -m cops.skill_install --client copilot --root /absolute/path/to/project --json
```

The standalone module also accepts `--target` as an alias for `--client`:
`python3.14 -m cops.skill_install --target copilot --root /absolute/path/to/project`.

The Python API is
`cops.skill_install.install_skills(client, destination_root, *, root=ROOT)`.
`root` selects the source checkout; `destination_root` is the explicit project
root. The result includes `client`, `root`, `skills_root`, and name lists in
`installed`, `unchanged`, and `skills`. `SkillInstallError` describes unsupported
clients, unsafe paths, missing assets, and conflicts.

Before syncing the shared pack, check for old COPS skill directories under
`.github/skills`, `.opencode/skills`, `.cursor/skills` and `.agent/skills`.
Both installers and read-only checks reject matching IDs there. Use a clean
project or review and move only the conflicting directories to a backup
outside the project. Preserve unrelated skills. No automatic migration runs.

## Client directories

| Project clients | Destination | Qualification scope |
| --- | --- | --- |
| `copilot`, `cursor`, `antigravity`, `opencode`, `devin` | `.agents/skills` | Shared project skills |
| `claude` | `.claude/skills` | Claude Code project skills |
| `codex`, `kiro` | `.agents/skills`, `.kiro/skills` respectively | Additional installer targets outside the six-client gate |

The installer always uses project paths. It never infers user-wide locations.
December 4 OpenCode 2.4.1 evidence used a different destination and does
not qualify shared discovery.

## Original 17 skills

Every installed directory has one discovery manifest, `scripts/run.py`, bundled
runtime files in `assets/`, and workflow instructions in `references/workflow.md`.
The `cops-` prefix distinguishes these installed instructions from other skills.

| Installed skill | Canonical package | Runnable local entrypoint |
| --- | --- | --- |
| `cops-adapt-sentinel-hunt` | `sentinel-hunt-workbench` | `huntwb.cli` |
| `cops-author-sentinel-kql` | `sentinel-hunt-workbench` | `huntwb.cli` |
| `cops-plan-sentinel-hunt` | `sentinel-hunt-workbench` | `huntwb.cli` |
| `cops-review-sentinel-hunt` | `sentinel-hunt-workbench` | `huntwb.cli` |
| `cops-test-sentinel-hunt` | `sentinel-hunt-workbench` | `huntwb.cli` |
| `cops-validate-sentinel-hunt` | `sentinel-hunt-workbench` | `huntwb.cli` |
| `cops-telemetry-proof-tracing` | `telemetry-proof-pack` | `proofpack.cli` |
| `cops-entra-identity-analysis` | `entra-identity-workbench` | `entrawb.cli` |
| `cops-detection-quality-review` | `detection-quality-workbench` | `detectionquality.cli` |
| `cops-exposure-triage` | `exposure-triage-workbench` | `exposuretriage.cli` |
| `cops-repository-context` | `security-logging-advisor` | `collect-repository-context.py` |
| `cops-attack-path-ingest` | `attack-path-workbench` | `attackpath.cli` |
| `cops-attack-path-map` | `attack-path-workbench` | `attackpath.cli` |
| `cops-attack-path-assess` | `attack-path-workbench` | `attackpath.cli` |
| `cops-attack-path-review` | `attack-path-workbench` | `attackpath.cli` |
| `cops-attack-path-trace` | `attack-path-workbench` | `attackpath.cli` |
| `cops-attack-path-report` | `attack-path-workbench` | `attackpath.cli` |

The six attack-path skills provide distinct workflow instructions around a shared
local evaluator and fixture playback. They do not represent six independent
collectors or six separately executed analyzers.

## Additional 21 skills

The catalog review lists the installed operation for each addition and explains
the disposition of all 36 skills reviewed. For mixed skills, the installed
workflow and launcher expose only the documented offline operation.
[Phase 1 skill review](phase1-skill-review.md)

## Run the copied commands

For example, after a Codex installation:

```sh
python3.14 /absolute/path/to/project/.agents/skills/cops-exposure-triage/scripts/run.py --help
python3.14 /absolute/path/to/project/.agents/skills/cops-exposure-triage/scripts/run.py demo
```

Each of the 38 launchers supports `--help` and `demo`. The demo uses bundled
synthetic input. For real local files, follow the help and workflow instructions,
use authorized inputs, and choose a new output directory with appropriate access
and retention. Synthetic results do not establish real export compatibility,
coverage of an environment, or successful remediation.

For all six graph facets, `scripts/run.py analyze
<skill-directory>/assets/fixtures/illustrative/input.json --output-dir
<new-output-directory>` runs the same evaluator. The workflow distinction is
which evidence the reader examines:

| Graph facet | Command and output to examine | Limit |
| --- | --- | --- |
| Ingest | `analyze`; `report.json` reconciliation, quarantine, G1/G2 | Declared coverage is not proven environment completeness. |
| Map | `query-intent --start ID --target ID --scope SCOPE`; JSON `render_status` | Returns `blocked_pending_docs`, not executable Wiz syntax. `analyze` emits no ATT&CK mappings without an approved reference bundle. |
| Assess | `analyze`; path `impact`, G5 in `report.json` | Business rating remains `unrated`; G5 is `unrated_pending_profile`. No business loss is calculated. |
| Review | `analyze`; `human_review`, cited facts and gate results | CLI leaves `human_review` empty. Bundled product review contracts require separate human disposition; no reviewer or provider is invoked. |
| Trace | `analyze`; supported, candidate and partial paths, G3/G4, `graph.json` | Structural support assumes the starting finding can be exploited; it does not establish exploitability. |
| Report | `analyze`; `report.md`, `remediation-ledger.json`, `completion.json` | Completion hashes artifacts. Proposed actions do not prove remediation or closure. |

The graph demo checks synthetic ingestion, structural path classification,
repeatability, completion hashes, and blocked query intent. Running that demo six
times does not demonstrate specialist review, business rating, live mapping, or
six distinct evaluators. Supporting product contracts are copied into `assets/docs/`
and `assets/agents/`; the installer does not execute those advisory prompts.

The six Sentinel facets also share one hunt catalog, static validator, reference
evaluator and offline demo. Their workflow instructions select evidence to inspect;
they do not supply six independent evaluators. Use the launcher under each installed
skill directory, with these local commands:

| Sentinel facet | Command | Evidence limit |
| --- | --- | --- |
| Plan | `list`, `explain H01`, `compatibility H01` | Catalog and declared telemetry requirements support a draft; they do not authorize query execution. |
| Adapt | `compatibility H01`, `explain H01` | Dated profiles declare support. Unsupported or unverified surfaces remain blocked. |
| Author | `render H01 --surface sentinel_analytics --params <skill-directory>/assets/examples/h01-parameters.json` | Typed parameters produce an artifact marked `rendered_not_executed` and `human_review_required`; no query is submitted. |
| Review | `explain H01`, `compatibility H01`; inspect saved validation and test evidence | Analyst review guidance does not perform independent human approval. |
| Test | `test H01 --seed 20260916` | The reference evaluator checks 48 curated cases, 250 perturbations and 12 mutations. It executes no KQL parser or engine and measures no production accuracy or latency. |
| Validate | `validate H01` or `validate library` | Local contract and fixture checks establish no live service compatibility. |

For example, prefix a command with
`python3.14 <skill-directory>/scripts/run.py`. Substitute the installed skill's
absolute directory. Replace synthetic example parameters with authorized scope
in a new local file before producing an artifact for review. Canonical workflow
instructions are preserved byte for byte in `references/workflow.md`; their
repository paths map to bundled runtime and data under `assets/`. Development
adapter and release packaging commands are outside the installed payload.
No Sentinel tenant connection, credential lookup or live service validation runs.

## Evaluate one Detection Quality rule

From the project root, supply one authorized rule and its matching labeled
fixture suite. Use Python 3.14 or later. The installed `SKILL.md` shows the
launcher path for that project. For Codex and other clients using
`.agents/skills`, the command is

```sh
python3.14 .agents/skills/cops-detection-quality-review/scripts/run.py evaluate --rule detection.json --fixtures cases.json --json --output quality.json
```

Substitute your filenames. Claude uses `.claude/skills` and Kiro uses
`.kiro/skills`. For a synthetic example, use the matching
`RULE-KQL-ENTRA-ANOMALOUS-SIGNIN.json` files from the skill's `assets/rules`
and `assets/fixtures` directories. That pair has 11 cases. Nine can be
evaluated, with four true positives and five true negatives. Two cases lack
required fields, so precision and recall are unavailable. Read `case_results`
in the report before explaining an individual outcome.

Choose a new path in a private directory you control. The command prints
the path and a summary after saving. An existing destination, including an
input file, causes exit code 2. Keep the original and choose a different
name for a new run. Omit `--output quality.json` to print the report, or omit
`--json` to request Markdown. If an earlier pack has different instructions,
install in a clean project as described below.

## Repeat installation and conflicts

An identical skill is returned in `unchanged`. An existing skill with different
instructions, runtime files, or additional files causes the entire preflight to
fail before any skill is added. Repeat installation is supported only when every
existing skill matches the current rendered bytes exactly. An installation from
an earlier revision can differ even when the operator has made no edits, including
when bundled Python files receive formatting changes. Such installations must use
a fresh project directory; the installer neither migrates nor overwrites them.
Keep the previous directory until its replacement is reviewed. The installer rejects symlinked project roots, client directories,
skill directories, and payload files. It resolves operating-system path aliases
such as macOS `/var` before checking directories inside the project.

All payloads are assembled before publication. If an ordinary filesystem write
fails, rollback removes only staged files whose inode identity and bytes remain
unchanged, then removes empty installer directories. It preserves concurrent
additions, edits, and replacement files; retained paths require operator review.
Publication is not atomic: another host or installer can observe a partial skill
and fail its preflight until publication finishes. This is a local operation under
the invoking user's filesystem authority; it does not isolate concurrent malicious
writes by the same user or authenticate canonical source content.

## Verify discovery and execution

The required Linux, macOS and Windows smoke checks each build a wheel and install
it in a fresh temporary virtual environment. From outside the checkout, the check
invokes the installed `cops` console script to verify help, offline diagnostics,
retired-command rejection, local detection validation and report exports. It
also runs the bundled detection-quality review and resumes it from its saved
checkpoint. Each platform then installs all 38 skills into six separate
client projects, verifies their manifest paths, and runs each copied
launcher with isolated Python from its project directory. The `--help` and
offline `demo` calls total 456 launcher commands per platform.

These checks cover the installed wheel and copied launcher behavior in both
layouts. Native client discovery and execution use the separate qualification
below. The wheel smoke check does not require or test symlink creation or
rejection on Windows. Run it locally with Python 3.14 and Git on PATH:

```sh
python3.14 -m pip install -r requirements.txt
python3.14 -m build --wheel --outdir dist
python3.14 tools/check_offline_wheel.py --wheel-dir dist
```

The required Linux fixture and installer checks appear under the existing
status name `Isolated service laboratory`.

From this checkout, run the installer, workflow and native qualification tests
with the project's test environment.

```sh
python3.14 -m pytest -q tests/test_skill_install.py tests/test_pack_*.py tests/test_native_skill_qualification.py tests/step_defs/test_skill_install_steps.py tests/step_defs/test_sentinel_native_skill_steps.py
python3.14 tools/qualify_native_skills.py --output /tmp/cops-native-skills.json
```

The first command exercises the client layouts, conflict handling,
synthetic fixtures and workflow-specific success and failure cases. The
second needs both client binaries on PATH. It creates a fresh project and
temporary user configuration for each client, compares the exact discovered
manifest paths to the installer registry, and executes each installed launcher's
`--help` and `demo` with isolated Python from outside the project.

Codex exposes discovery through `skills/list` and execution through
`command/exec`. OpenCode exposes discovery through `/api/skill` and execution
through `/api/shell` on a temporary authenticated loopback server. Codex runs
these commands with network access disabled. OpenCode's shell uses the host's
network permissions. The qualification uses reviewed local inputs and requests
zero model turns.

The JSON evidence records the client and Python versions, manifest paths and
hashes, command exit codes and output hashes. A complete run covers 38 manifests
and 76 commands per client. This verifies host discovery and execution on
synthetic examples. Model selection and production-data coverage require
separate evidence.
