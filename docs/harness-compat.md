---
layout: documentation
title: "Harness compatibility"
---

# Harness compatibility

Use the current stable releases from December 14, 2026 onward. Prepare the
project once before opening a client. Five targets share one copy of the
38-skill pack. Claude Code uses its own directory. No launch hook changes the
checkout and there are no empty files to shadow fallback instructions.

Before syncing the shared pack, check for old COPS skill directories under
`.github/skills`, `.opencode/skills`, `.cursor/skills` and `.agent/skills`.
Both installers and read-only checks reject matching IDs there. Use a clean
project or review and move only the conflicting directories to a backup
outside the project. Preserve unrelated skills. No automatic migration runs.

## Install and verify

With the COPS wheel installed and Python 3.14 available, try a clean project.

```sh
project="$(mktemp -d)"
cops harness list --json
cops harness detect --root "$project"
cops harness diff --client copilot --root "$project"
cops harness sync --client copilot --root "$project"
cops harness sync --all --root "$project"
cops harness check --all --root "$project"
python3.14 -I "$project/.agents/skills/cops-exposure-triage/scripts/run.py" demo
```

Use a single client ID from the table for the smallest install. The second
sync above reuses the shared files and adds Claude. All commands accept
`--json`. Detection reports possible readers of existing directories, so
one shared directory can yield five names even when no clients are installed.
It never selects a target. Diff and check are read-only. In their layout
records, `installed` lists proposed additions. Check exits 1 for missing
content. Conflicts or unsafe paths fail all three operations. A successful
second sync adds zero files. See the [installation guide](skill-installation.md)
for dependencies and the full pack.

## Evidence by surface

The macOS wheel test installed 38 launchers per client in separate projects.
All 456 isolated help and synthetic demo actions passed. This includes Detection
Quality, SOC Investigation planning and review, and Exposure Triage. Security
Logging restart recovery is checked separately by
`tests/test_operations_recovery.py`. No remote assessment or model turn is
part of this gate.

| Client and documented discovery | ID | Project directory | Native evidence on December 14 |
| --- | --- | --- | --- |
| [Claude Code](https://code.claude.com/docs/en/skills) | `claude` | `.claude/skills` | Unavailable |
| [GitHub Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-skills) | `copilot` | `.agents/skills` | 1.0.125 discovered 38 enabled skills. Execution unverified |
| [Cursor Agents Window](https://cursor.com/docs/skills) | `cursor` | `.agents/skills` | Unavailable |
| [Antigravity](https://antigravity.google/docs/customization-discovery/) | `antigravity` | `.agents/skills` | Unavailable |
| [OpenCode](https://opencode.ai/docs/skills) | `opencode` | `.agents/skills` | 2.5.1 discovered 38 and ran 76 actions via loopback |
| [Devin](https://docs.devin.ai/product-guides/skills) | `devin` | `.agents/skills` | CLI and cloud unverified |

For native checks use a new HOME and a new project per client. Record the
stable build, surface, exact discovered paths, enabled state, duplicate names
and isolated demo results. Copilot CLI's `skill list --json` and OpenCode's
[local qualifier](skill-installation.md) each also returned three built-ins.
OpenCode's shell API does not enforce network isolation. Keep provider
credentials out of the test. Verify editor, terminal and hosted behavior
independently. Never infer agent, plugin or server support from skill discovery.

Follow [native qualification progress](https://github.com/sodejm/cops/issues/414).

## Migration and recovery

Close project writers. Preserve your existing directory and review any old
client-specific copies, including `.opencode/skills`. Prepare a fresh root
and compare customizations before switching. Do not point a client at multiple
versions of one skill. In a dual install, inspect which copy the client selects
and check for duplicate IDs. If a client lists duplicates, use a single layout
in a clean project. If discovery is empty, verify trust, scope, exact project
path and stable build, then reopen the project. Do not grant server access to
fix discovery.

Sync preflights all selected destinations. A conflicting file stops the batch.
Ordinary publication failures roll back new skills. After interruption or
unexpected drift run check and rebuild in a fresh root. To roll back, switch
back to the preserved project. No automatic removal or overwrite occurs.

## Contributor files and maintenance

[AGENTS.md](https://agents.md/) describes repository instructions. The
[Agent Skills format](https://agentskills.io/specification) standardizes
skill contents. Each host controls discovery. See [ADR 0003](https://github.com/sodejm/cops/blob/main/docs/decisions/0003-harness-compat.md).

- Root `AGENTS.md` links the [repository contract](https://github.com/sodejm/cops/blob/main/docs/AGENT_CONTRACT.md).
  `CLAUDE.md` imports it. `GEMINI.md`, Copilot instructions and Cursor rules
  retain host routing. Keep the root short for [Devin Cloud](https://docs.devin.ai/onboard-devin/agents-md).
- `.agents/skills` holds 22 contributor skills. Generate their Claude mirror
  with `make sync-agent-adapters`. Preserve additional Squad skills.
  `.agents/workflows` points to repository-check and repository-delivery-gate.
  The installed product pack comes from plugin sources, independently.
- `.github` owns Copilot agents, skills, CI and repository templates.
  `.claude`, `.cursor`, `.opencode`, `.codex` and `.kiro` retain native
  agents or routing. Codex and Kiro remain optional installer targets.
  Keep [Squad](https://github.com/sodejm/cops/blob/main/docs/SQUAD.md) state in `.squad` and Spec Kit context in `.specify`.
- Review [MCP trust](https://github.com/sodejm/cops/blob/main/docs/MCP.md) separately for root `.mcp.json`, its example,
  `.copilot`, Cursor, Codex, Kiro and `opencode.json`. Only enable servers
  explicitly. Leave `.vscode`, Git settings, editor, lint, secret-scanning
  and commit-hook files outside the installer.
- Edit portable `plugins/<category>/<plugin>/plugin.json` first. Keep
  host-only display metadata in `scripts/agent/native_overrides.json`.
  Run `python3 -m scripts.agent.native_manifests --write` with clean tracked
  outputs. Inspect the 23 Claude and 23 Codex manifests and all three
  marketplaces, including `.claude-plugin`. Keep vendored locks unchanged.
- Run `make check-harnesses` for generated content, operator permissions,
  MCP and marketplace drift. Run `make check-offline-wheel` and `make check`
  before handoff. On client updates review upstream paths and repeat native
  checks before extending claims. See the [push gate](https://github.com/sodejm/cops/blob/main/docs/LOCAL_PUSH_GATE.md).
