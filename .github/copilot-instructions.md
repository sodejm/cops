# GitHub Copilot Adapter

Follow the canonical `AGENTS.md` and `docs/AGENT_CONTRACT.md`.

## Automatic Squad routing

For implementation work, follow the automatic Squad orchestration section of
`AGENTS.md` and `docs/SQUAD.md`; load the roster and route independent work
automatically. Root policy takes precedence over generated Squad defaults.

## Detection Quality requests

When an operator asks to check detections, send the original request unchanged to `cops/request`. If it returns a scope question with choices, ask that one question and wait. Then send the original request and the operator’s verbatim answer in `reply`. If the tool returns `input_required`, relay the missing evidence and pause the review.

On acceptance, use the interpretation and first step in plain language and continue with the run ID in the same turn. Report the run ID, synthetic case counts, gaps by platform, and which suites were evaluated or reused.

When asked to resume, use the matching run ID in this chat. If several runs match, ask which one. If the ID is missing, ask for the saved ID. Start a fresh review only when the operator requests one. The optional COPS agent uses the same tool.
