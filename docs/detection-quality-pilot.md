# One request for a Detection Quality review

## In Copilot chat

Native Copilot chat and chat resume remain unverified. The local checks below
cover the MCP server and CLI. If your client cannot start or continue a review,
you can [start a separate terminal review](#from-the-command-line).

To try the chat integration, open this checkout as a trusted workspace with
Python 3.14 or newer available to the host as `python3`. Check that your client
has enabled the COPS server from `.mcp.json` and lists `cops/request`. You can
also try the optional **COPS** custom agent. See the [VS Code MCP configuration
reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration).
Ask in chat for the bundled review.

> Check whether our Sentinel and Splunk detections catch the bundled cases.

If the client sends that request to `cops/request`, COPS selects the registered
Detection Engineer, workbench and skill. A run ID confirms acceptance. Save it
in case the review stops. The client must continue the run using that ID before
it can report the affected cases. Look for results from both suites.

If the review stops after acceptance, try asking in the same conversation.

> Resume my review.

Supply the original run ID if the client cannot identify the review or you
start another chat. Keep the same user, checkout path and state directory.
Chat checkpoints are grouped by checkout under `$XDG_STATE_HOME/cops/copilot`
(default `~/.local/state/cops/copilot`). A fresh request starts a separate review.

## From the command line

From the repository root, ask COPS to evaluate the packaged rules and explain
the gaps. The command selects the registered Detection Engineer, its Detection
Quality workbench and its `detection-quality-review` skill. The skill's local
reference evaluator runs both fixture sets and records each case outcome in
the checkpoint. The first command shows each rule and its gaps. The second
rechecks the saved results and includes each suite's receipt digest in the JSON.

```sh
python3 -m cops ask "Check the bundled Sentinel and Splunk rules against their labeled fixtures and explain the coverage gaps." --run-dir ./quality-run
python3 -m cops ask --resume ./quality-run --json
```

For a single rule and your own labeled cases, see the
[one-rule example](https://github.com/sodejm/cops/blob/6d4ea05bb9544dbc04a9af7b879b794ea5290e84/docs/skill-installation.md#evaluate-one-detection-quality-rule)
from [#429](https://github.com/sodejm/cops/pull/429). That revision adds
`evaluate --json --output` for saving a report to a new file. A report
file cannot resume a bundled review.

The `ask` options `--run-dir` and `--resume` apply only to Detection Quality
terminal reviews. Supply a **new directory** with `--run-dir`. Omitting it
creates a private run directory beneath `$XDG_STATE_HOME/cops/detection-quality`
(default `~/.local/state/cops/detection-quality`). The command prints the
directory to standard error before evaluation. Pass that directory to
`--resume` to continue an interrupted review or recheck a completed one.
Chat run IDs and sign-in case directories cannot be used here.
Use `python3 -m cops route` with the same request to preview the selected
profile and skill.

The coordinator verifies the report against its schema, rule identity, ordered labeled cases, missing telemetry and aggregate counts. It commits each verified suite and its digest together. A resume rechecks both the saved evidence and the fingerprint of the packaged rules, fixtures, skill, evaluator and schema. Concurrent resumes serialize on the checkpoint. An interruption before a suite commits can repeat that local evaluation. An interruption after commit reuses its report. Treat the directory as trusted local state. These digests cannot authenticate evidence against someone who can replace the entire checkpoint.

The packaged Sentinel suite contains two cases with absent or null `IPAddress`. One Splunk case lacks `ScriptBlockText`. The report keeps all three cases visible and withholds fixture precision and recall when a suite has missing telemetry. A verified review establishes how the offline reference evaluator handled the synthetic fixtures. A native query engine and a production telemetry pipeline require their own evidence.

## Persistent headless operations

The general operations interface provides a separate persistent lifecycle for this
same bounded fixture review. Discover it with `python3 -m cops operations list`
and use the [README example](../README.md) to
start it. The CLI accepts versioned JSON on stdin; `python3 -m cops operations
mcp` exposes the same operations over local stdio. The
[headless interface contract](../specs/headless-interface.spec.md) defines the
closed requests and response envelope.

An identical start retry with the same request ID returns the same run; changed
inputs conflict. `status` verifies saved state without evaluation and reconciles
a lost response. Use its current version after a conflict. `advance` evaluates
one outstanding suite, while `resume` evaluates the remaining suites in order.
`recover` reclaims an abandoned claim without evaluation; an active evaluator
retains its claim. `cancel` is terminal, including during evaluation, and a late
result cannot override it. Completed runs are terminal too. Receipts bind the
results to the packaged inputs; the private checkout-bound store and this
operation are independent of the directory-based pilot checkpoints above.
Results describe synthetic fixtures and do not authorize execution. A claimed
stage exposes a durable assignment for the exact registered Detection Engineer
skill, input digest and ordered cases. The fixed local evaluator returns a
typed report bound to that assignment; acceptance verifies the full synthetic
report against the canonical oracle. An identical return delivered twice
reconciles to one receipt, including after restart. A conflicting or late
return fails closed. These bindings do not authenticate a separate agent.

## Routing decisions

The general router on the pilot's starting revision scored the Sentinel/Splunk request as a three-way tie below its 0.65 confidence floor. The fixture operation now recognizes a complete positive request, resolves its registered owner and selects the exact skill. Its fixed rule and fixture inputs come from the package. The CLI preview uses the same selection. General specialist thresholds and model configuration are unchanged.

The recognizer accepts the pilot name, both platform names in either order
and requests for both Detection Quality fixture sets. For “Check these
detections,” the CLI and MCP tool ask whether to review both bundled Sentinel
and Splunk examples or the operator’s own rule data. Reply “Both bundled
Sentinel and Splunk examples” alongside the original request. The CLI runs
both suites and saves verified receipts. In chat, completion depends on the
client continuing the run. A choice of custom data, a single platform, a
negation or a request for an additional action leaves the review unstarted.
The bounded language can miss paraphrases. General routing calibration uses
a separate held-out corpus.

## Local timing

Seven interleaved samples per cell use the same two packaged suites, verify the
outcomes of all 18 cases including three schema errors, and yield matching
suite receipts across revisions. Both revisions
use the same Python interpreter with bytecode reads and writes disabled. Each
cold sample launches and initializes a fresh local MCP process. Warm samples
reuse an initialized process. The first response accepts a clear request or
asks for more information. The verified time includes the automatic continuation
call. Times are median milliseconds on one macOS development host and exclude
operator typing and hosted chat latency.

The clear request is “Check whether our Sentinel and Splunk detections catch the
bundled cases.” For “Check these detections,” baseline revision `8b5ac64e`
required a complete restatement. The updated flow accepts the short scope reply
alongside the original request.

| Request and process | Baseline first response | Updated first response | Baseline verified | Updated verified | User turns |
| --- | ---: | ---: | ---: | ---: | ---: |
| Clear, cold | 402.36 | 399.74 | 573.59 | 569.51 | 1 → 1 |
| Clear, warm | 4.82 | 4.97 | 122.98 | 123.62 | 1 → 1 |
| Ambiguous, cold | 394.13 | 399.38 | 569.17 | 577.17 | 2 → 2 |
| Ambiguous, warm | 0.10 | 0.12 | 126.20 | 127.67 | 2 → 2 |

Warm verified times differed by less than 2 ms. A second comparison with 11
samples per cell put the ambiguous cold median at 571.89 ms before the change
and 574.29 ms after it, with overlapping sample ranges. These measurements cover
local tooling on synthetic fixtures.

## Coordinator issue plan

COPS already uses Squad for contributor coordination. Squad gives each assignment a named owner, scoped context and expected return. Its coordinator combines the returns, while the Scribe preserves decisions for later sessions. For this operator workflow the reusable pattern is one accountable coordinator and a small, verifiable specialist return. The current specialist can produce that return with the local evaluator, without the cost or availability requirements of another model session. [Squad architecture](https://github.github.com/squad/docs/concepts/architecture/) · [Spawn templates](https://github.com/github/squad/blob/dev/templates/spawn-reference.md) · [Skills](https://github.github.com/squad/docs/features/skills/) · [COPS contributor workflow](SQUAD.md)

| Work item | Owner and dependency | Status and acceptance evidence |
| --- | --- | --- |
| Register Detection Quality in the headless operation lifecycle | Coordinator owner, scoped delivery in [#361](https://github.com/sodejm/cops/issues/361), building on [#334](https://github.com/sodejm/cops/issues/334). | Delivered in the bounded general operations interface: idempotent start, status, advance, cancel, recover and resume, with verified suite receipts and a public run ID. |
| Specify a typed specialist handoff and return for offline fixture reviews | Workbench and evidence owners, scoped [#362](https://github.com/sodejm/cops/issues/362). | Implemented: each claim persists the exact registered target, skill, input and snapshot digests, ordered cases and completion condition. The typed return binds the assignment and exact report digest; rejection and exact redelivery are covered by acceptance tests. |
| Calibrate selection and clarification | Routing owner, extend the held-out corpus in [#336](https://github.com/sodejm/cops/issues/336) and the clarification work in [#337](https://github.com/sodejm/cops/issues/337). | Blind evaluation reports correct owner **and** skill, missed eligible requests, unwanted starts and unnecessary questions separately. Include negation, exclusions, quotation, novel paraphrases and two independent asks. Every unwanted start in the boundary suite fails the gate. One clarified answer can complete the original request. |
| Qualify long-running recovery for a second defensive artifact review | Coordinator and validation owners, after the lifecycle and handoff items. | Exercise termination before and after acceptance, two simultaneous resumes, cancellation during evaluation, a stale return, and exhausted time or step budgets. Accepted stages stay accepted. One terminal result contains evidence for every required stage, and no new assignment starts after cancellation. |

The operation has one locally owned run and two durable suite receipts. This delivery does not establish cross-host or independently authenticated specialist execution. The pilot does not require a second scheduler, agent message bus, or global routing threshold change.
