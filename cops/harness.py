"""Explicit, project-scoped preparation for current harnesses."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SHARED = ".agents/skills"
TARGETS = {
    "copilot": SHARED,
    "cursor": SHARED,
    "antigravity": SHARED,
    "opencode": SHARED,
    "devin": SHARED,
    "claude": ".claude/skills",
}
CLIENT_PATHS = {**TARGETS, "codex": SHARED, "kiro": ".kiro/skills"}


def linked_path(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def register(parsers) -> None:
    parser = parsers.add_parser("harness", help="inspect or prepare project skill layouts")
    commands = parser.add_subparsers(dest="operation", required=True)
    for name in ("list", "detect", "diff", "check", "sync"):
        sub = commands.add_parser(name)
        sub.add_argument("--json", action="store_true")
        if name != "list":
            sub.add_argument("--root", type=Path, required=True)
        if name in {"diff", "check", "sync"}:
            selection = sub.add_mutually_exclusive_group(required=True)
            selection.add_argument("--client", choices=TARGETS)
            selection.add_argument("--all", action="store_true")


def command(args: argparse.Namespace, root: Path) -> int:
    from .skill_install import SkillInstallError, install_layouts, project_path

    op = args.operation
    try:
        if op == "list":
            result = {"clients": TARGETS}
        elif op == "detect":
            project = project_path(args.root)
            candidates = []
            for client, path in TARGETS.items():
                destination = project / path
                if not linked_path(destination.parent) and not linked_path(destination) and destination.is_dir():
                    candidates.append(client)
            result = {"candidates": candidates}
        else:
            clients = list(TARGETS) if args.all else [args.client]
            layouts = install_layouts(clients, args.root, root=root, dry_run=op != "sync")
            result = {"layouts": layouts, "drift": op != "sync" and any(row["installed"] for row in layouts)}
    except (SkillInstallError, OSError) as error:
        if args.json:
            print(json.dumps({"error": str(error)}))
        else:
            print(f"error: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=None if args.json else 2))
    return int(op == "check" and result["drift"])
