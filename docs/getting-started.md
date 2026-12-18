---
layout: documentation
title: "Getting Started with COPS"
description: "Start with a security goal, try local examples, and understand the offline evidence boundary."
---

# Getting started with COPS

Start with what you want to accomplish. You do not need to know a plugin name,
prepare a signed engagement, or connect a live account to ask for help or draft
a plan. In an assistant with the relevant COPS skills available, try:

- “Help me plan a security assessment.”
- “Help me understand this suspicious login.”
- “List the endpoints in this API specification.”
- “Help me decide what security logs my app needs.”

The assistant can draft next steps from the information you have and mark what
is missing. If the goal is ambiguous, it should ask a short question about the
outcome you want. A draft is not an approved or validated execution plan.

## Try it locally

The core CLI requires Python 3.14 or newer. Use an existing checkout, or clone
with Git and network access:

```bash
git clone https://github.com/sodejm/cops.git
cd cops
```

Run the `python3 -m cops` examples from the checkout root. The sample
sign-in files under `tests/` require a checkout. If you installed the
CLI, you can use `cops ask` with your own approved, redacted local export.

Preview a goal, then inspect the SOC workbench as an example.

```bash
python3 -m cops route "Help me understand this suspicious login"
python3 -m cops info soc-investigation-workbench
```

Routing can recommend a specialist or ask for clarification. You can review a
sign-in export with `ask` even if the preview suggests no specialist. Routing
does not launch an agent, contact a target, or grant permission.
No assistant installation or cloud credentials are needed
for these CLI commands. Run `python3 -m cops list` to browse the current catalog,
or `python3 -m cops doctor` if you need environment diagnostics.

If you know what evidence you have but are unsure how to ask, try
`python3 -m cops explain "Can you take a look?" --input-kind source-diff`.
The preview shows a scope question or a plain-language interpretation and first
step. Add `--details` for registered tools and input tiers.

For a Detection Quality review, start with `python3 -m cops ask "Check these detections"`.
The command asks which data to use and exits with status 2. To choose the
packaged fixtures, repeat the original request and include your answer.

```bash
python3 -m cops ask "Check these detections" --reply "Both bundled Sentinel and Splunk examples"
```

A request that already names the two packaged suites can start the review
directly. The report summarizes gaps across the synthetic examples.

```bash
python3 -m cops ask "Review both bundled Sentinel and Splunk fixtures"
```

To review a sign-in, try the
[synthetic JSON example](https://github.com/sodejm/cops/blob/main/tests/fixtures/soc_case/redacted_entra_conflict.json)
from the checkout. You can substitute your own local file in the
[redacted Entra format](https://github.com/sodejm/cops/blob/main/plugins/detection-hunting/soc-investigation-workbench/README.md#immutable-offline-case-revisions).
Choose a new output directory. The first response is an investigation brief with
evidence references, coverage gaps, and a next action.

```bash
python3 -m cops ask "Review all sign-ins in this export for unusual activity." \
  --entra-export tests/fixtures/soc_case/redacted_entra_conflict.json \
  --output ./signin-review
```

The command saves a case revision, report, and lifecycle handoffs under
`signin-review`. Add `--case-id` to supply an opaque alias or `--json` to receive
the brief and artifact paths as JSON. The review uses only the supplied file.

For an installed CLI, replace `./approved.json` with an export you have
permission to review in full. Choose a fresh destination for the case.

```bash
cops ask "Review all sign-ins in this export for unusual activity." \
  --entra-export ./approved.json --output ./local-review
```

Choose a trusted local parent directory with room for the case. The command
prepares the files in a private `.cops-case-*` directory beside the destination
and renames it when the case is complete. On POSIX systems it briefly reserves
the destination with an empty directory. If your storage policy forbids even
temporary files beside the destination, skip this workflow.

After a `case_output_failed` error, check free space and permissions. An
interrupted save can leave private files or an empty reservation behind.
Check for a complete report and any active writer before retrying. Use an
unused path and protect leftover files like the export itself.

For a saved sign-in case, use the [SOC case commands](https://github.com/sodejm/cops/blob/main/plugins/detection-hunting/soc-investigation-workbench/README.md#immutable-offline-case-revisions).
Use `case-followup` to reopen a report or `case-resume` to continue from a
shift handoff. The `ask` options `--run-dir` and `--resume` apply only to
[Detection Quality reviews](detection-quality-pilot.md#from-the-command-line).

### Clarify a sign-in request

If you mention an account or provide an export without saying what to assess,
`cops ask` can ask one question. Run the first command without a file to see the
question. Only if the CLI asks for clarification, repeat the original
request with `--reply` and both file options.

```bash
python3 -m cops ask "Can you help me check this account?"
python3 -m cops ask "Can you help me check this account?" \
  --reply "Check these sign-ins for unusual activity." \
  --entra-export tests/fixtures/soc_case/redacted_entra_conflict.json \
  --output ./clarified-signin
```

The first command exits with status 2. With `--json`, look for
`clarification_required` and read `question` and `message`. If you already
supplied the file and output options, repeat them. A vague reply returns
`input_required` with guidance. Neither response opens the export or creates
a case. For a clear question missing its file, add both options without
`--reply`. Use a fresh output directory for each new case.

Ask directly whether the sign-ins look unusual. A comment such as
“Some records are suspicious” after a request to check the file format
does not start an assessment. This also applies to replies.

The assessment uses the entire export. The command cannot select rows
from a prior conversation or filter a file for you. If it asks about scope,
prepare a redacted export containing only the records you want assessed.
If the question concerns one location and you want every location reviewed,
repeat the request with both file options and
`--reply "Please use every row in the file and look for unusual logins."`
Saying “Everyone, please” alone leaves the scope unclear. A restriction
such as “from this morning” still requires a narrower export.

You can also start with “I need the full login export reviewed for
suspicious activity.” If you add “Ask me first”, COPS leaves the file
closed. Once you have permission, start again with a new assessment
request and both file options. Omit `--reply` on that first turn.

If you start with “Here’s my login download. Could you help me with it?”,
COPS asks what to check. “Yes” and “the whole file” leave that question
open. Repeat your request with both file options and
`--reply "Review every sign-in in the attachment for unusual activity."`
if that is the review you want.

If you ask “Look for unusual sign-ins in my export. The first day or the
last week? I can’t decide,” a reply of “Yes” leaves the selection open.
To include every row, you can reply “We’ve decided. Check the complete
export now for unexpected logins.” Otherwise, supply a file containing
just the rows you choose.

If you say “I cannot decide whether to proceed” or “My manager has yet
to permit this,” a whole-file reply still leaves the file closed. Start
again once you’ve decided and have permission. COPS recognizes specific
phrases and cannot verify anyone’s authority to share the file.

“Review morning sign-ins for unusual account access” asks about activity
in the records. COPS asks which records to use before opening the file.
If you have permission for the full export, you can reply “Review every
sign-in in the attachment for unusual activity.”

A limit on what you may share still applies after you reply.
For example, “Permission covers the morning entries” limits access.
Start again with a file containing only those entries. If the owner
approved the entire export and you simply prefer to review the morning
entries, you can change that preference in your reply. For example,
“I have permission to review the entire file, but assess only the morning
sign-ins for unusual activity” prompts for a choice before COPS opens the
file. To keep the morning limit, supply an export with just those rows.

“I’m asking for a read on whether all sign-ins in the export look unusual”
requests an assessment directly. Adding “Ask the owner before opening it”
keeps the file closed.

Try “Please assess whether the logins look ordinary or unusual. Ask me
to choose between all entries and just the night shift before opening
it.” COPS waits for your choice. To use every row, repeat the request
with `--reply "I choose the complete export."` If another person needs
to decide, get their decision first and start a new request.

You can also say “I can’t tell whether any sign-ins look unusual.
Can you review the lot?” Here the doubt concerns the result. If you
are unsure whether you may review the records, COPS leaves them closed.
When answering a question, give a clear objective such as “The whole
file. Assess whether the sign-ins are routine or unusual.” Two words
for the same outcome, such as “normal or routine,” leave the question
unanswered.

For one event, repeat the request with both file options and
`--reply "Check whether the single sign-in in the supplied file was unusual."`
The file must contain exactly one sign-in and no other observations.
If the scope does not match, the command returns `input_required` and
creates no case. A malformed file returns `invalid_local_evidence`.

A reply such as “Review all sign-ins before 04:16 for unusual activity”
still limits the time range. The command pauses on a recognized limit.
If you ask about account activity before noon, a reply that says “Check
these sign-ins for unusual activity” keeps the noon cutoff in effect.
Prepare a redacted file with only the intended records and check its time
window before confirming a review of the whole file.

To include every record in that file, repeat the request with
`--reply "Review all sign-ins for unusual activity."` If the one open question
is whether to include accounts beyond the administrative group, you can reply
“Include the administrative accounts and all other accounts in this export.”
For a question about keeping only successes or failures, confirm a review of
the entire file or prepare a redacted export with the chosen outcome. If you
choose to exclude a named device group, prepare a redacted export without
that group. A vague answer leaves the file unopened. The command cannot access
live services or change accounts.

If you decline the assessment or request a different output such as a count
or a draft note, the command can return `input_required` without asking for
a reply. It leaves the records unopened. If your goal changes, start a new
request. A reply cannot override a recognized refusal.

Supply an export only when you have permission to review every record in
it. Leave off the file and output options when trying out a question or
waiting for approval. The CLI recognizes some examples, quoted questions
and requests to wait. It cannot determine whether you have authorization.
If the command stops without asking a question, start a fresh request once
you have permission. For example, ask “Review all sign-ins in this export
for unusual activity.”

For example, a ticket might say "only yesterday" even though your question
asks about all sign-ins. The CLI leaves the export closed. A reply asking
for every record cannot clear that restriction. Check the approved dates,
prepare an export limited to those dates and start a new request in your
own words. A reference such as `The ticket says "one record"` can instead
prompt a question about which records to review.

“Review all support team sign-ins for unusual activity” limits the
review to one team. “Review all sign-ins near the staff meeting for
unusual activity” limits it to a time window. In both examples, the
CLI asks whether to review the entire export. If the file includes
other records, prepare a smaller export first. The CLI cannot filter
the file for you and can miss limits expressed in other ways.

Suppose you ask for a review and add “I haven’t decided whether to
include failed attempts.” The CLI can ask which records to include. You
can confirm the entire file or start over with a smaller export. If you
haven’t decided whether to proceed at all, wait. A reply choosing every
record answers only the question about coverage.

For example, “Check the file format” asks about the export itself. The
sign-in review cannot perform that task. A reply choosing all records
cannot turn a format check into an assessment. If you want a review
later, ask for one in a new command. The same applies if you asked for
help wording a question or said to wait until you return.

“Check every sign-in for the training account” still names a subset.
Prepare an export containing only the records you may review. When you
have permission, ask “Do any sign-ins in this file look unusual?” If the
CLI asks which records to include, choose the whole file only when every
record belongs in the review. A reply about records cannot grant pending
approval.

This English-language check recognizes common requests to assess unusual
sign-ins. It may ask you to rephrase. For a direct review the request digest uses
the original question. After clarification it uses the accepted reply. The command keeps no conversation between calls.
It cannot change an account or retrieve current data.

### Try the synthetic example

From the **source checkout**, run the synthetic SOC example and package checks.

```bash
python3 -m cops demo soc-investigation-workbench
python3 -m cops check soc-investigation-workbench
```

These commands exercise the checkout with synthetic inputs.
For a complete investigation, follow [Investigate possible malicious access](investigate-malicious-access.md).

**Using the installed wheel?** Run `cops list --skills --json` to browse the
runnable skills or `cops diagnostics --package sentinel-hunt-workbench --json`
to check a bundled workflow. Copied skill launchers offer their own synthetic
demos. The installed CLI requires a checkout for `doctor`, plain `list`,
`info`, `demo`, `check`, `validate` and `generate`. If you see that message,
switch to the repository root and use `python3 -m cops` as shown above.

## Check the wheel and standalone bundle

If the v0.1.0 release provides these assets, put
`cops-0.1.0-py3-none-any.whl`, `cops-headless-0.1.0.tar.gz`, `sbom.cdx.json`
and `SHA256SUMS` in an otherwise empty private directory. Confirm the origin
of `SHA256SUMS` through a trusted release channel before running any commands.
Check that it lists exactly those three assets. Matching hashes establish that
the files agree with that manifest. They cannot authenticate its publisher.

From that directory, use a POSIX shell with `shasum`, `mktemp` and Python 3.14
with `venv` and `ensurepip` available. The example uses bundled synthetic
fixtures and needs no accounts, tokens or case files.

```sh
(
  set -eu
  umask 077
  shasum -a 256 -c SHA256SUMS
  work=$(mktemp -d "$PWD/cops-check.XXXXXXXX")
  printf 'Disposable directory: %s\n' "$work"
  python3.14 -I -m venv "$work/venv"
  "$work/venv/bin/python" -I -m pip --isolated --disable-pip-version-check \
    install --no-index --no-deps ./cops-0.1.0-py3-none-any.whl
  mkdir "$work/standalone"
  python3.14 -I -m tarfile --filter data -e cops-headless-0.1.0.tar.gz "$work/standalone"
  launcher="$work/standalone/cops-headless-0.1.0/cops_headless.py"
  python3.14 -I -B "$launcher" --verify
  prompt='Review both bundled Sentinel and Splunk fixtures'
  "$work/venv/bin/cops" ask "$prompt"
  python3.14 -I -B "$launcher" ask "$prompt"
)
```

Look for three `OK` lines and a standalone status of `verified`. Both commands
should report the same Sentinel and Splunk results. The bundled example
evaluates 15 of 18 synthetic cases. The other three demonstrate schema errors.
Stop on any failed check.

The printed `cops-check.*` directory holds this run's virtual environment and
standalone copy. Once finished, remove only that exact directory, including
after a failed installation. Keep the original downloads and manifest. No
virtual environment activation or system-wide uninstall is needed.

## What you need at each stage

| Stage | Enough to start | Boundary |
| --- | --- | --- |
| Discuss or draft | A goal and any context you have | Record unknowns; do not invent scope, evidence, or approval. |
| Inspect local evidence | Permission to process the supplied files | Use the relevant parser, protect secrets, and report missing evidence. Listed hosts are not authorized targets. |
| Validate a contract | Required fields for that contract | Run its validator. Incomplete draft notes are not a valid Engagement or ActionPlan. |

For locally installable skills and their exact evidence boundaries, see the
[offline pack guide](skill-installation.md). The former worker and provider
interfaces are covered by the [retirement record](decisions/0002-lab-engine-retirement.md)
and are unavailable in this release. Install native skills with
`python3.14 -m cops install-skills --target codex --root /path/to/project`
or use `--target opencode` for OpenCode.

## Continue when needed

- [Plugin guide](plugin-guide.md): package usage and assistant integration.
- [Specialist agents](specialist-agents.md): routing, proposed critical-task review, and authorization.
- [Runnable workflows](plugin-playbacks.md): examples and reference material for every plugin.
- [Verification playbooks](plugin-verification.md): qualification and evidence requirements.
- [Troubleshooting](troubleshooting.md): environment and offline installation help.
- [Contributor guide](contributing.md): development setup and full repository tests.

Core CLI commands use the Python standard library. Contributor dependencies are listed in `requirements.txt`.
