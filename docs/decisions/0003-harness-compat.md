# ADR 0003. Explicit harness preparation

- Status: accepted
- Date: 2026-12-14
- Owners: COPS maintainers

## Context

Clients discover configuration at different times. A placeholder can hide a
fallback instruction. Some clients scan at clone time and several may share
one project. Agent Skills specifies contents while discovery is client-specific.

## Decision

Keep AGENTS.md and its linked contract authoritative. Keep portable plugin.json
and the existing skill renderer as sources. Share .agents/skills across five
clients, render .claude/skills for Claude Code and keep native loaders only
where they carry distinct behavior. Prepare explicitly before opening a client.
Treat detection as a hint. Keep tool trust and server registration separate.

## Alternatives considered

First-prompt writes race discovery and cause churn when clients share a tree.
Six checked-in packs multiply maintenance and divergence. Symlinks complicate
archives and trust boundaries. A universal plugin manifest cannot convey all
agent permissions or MCP launch formats.

## Consequences

One shared skill change affects five clients. Test all six layouts and retain
surface-specific native evidence. Do not silently delete old paths. Preserve
customizations, migrate to a clean root and revert the change to roll back.
Keep unrelated client integrations available outside the acceptance baseline.

## Validation

Run make check-harnesses and make check-offline-wheel. Require no drift on
repeat, fail closed on conflicts and verify native discovery independently.
