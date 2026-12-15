"""Read-only verification of the repository's host-specific adapters."""

import json
import tomllib
from pathlib import Path

from cops.orchestration_adapters import OPERATOR_PATHS, TOOL_ALLOWLIST, plan_orchestration_adapters
from scripts.agent.native_manifests import changes, parse_json

ROOT = Path(__file__).resolve().parents[2]


def check_mcp(root: Path) -> None:
    """Reject permission, environment, host or launch drift across managed projections."""
    launch = {"command": "npx", "args": ["--ignore-scripts", "-y", "@bradygaster/squad-cli@2.0.0", "state-mcp"]}
    operator = {
        "type": "local",
        "command": "python3",
        "args": ["-m", "cops.copilot"],
        "cwd": ".",
        "tools": [item.removeprefix("cops/") for item in TOOL_ALLOWLIST],
    }
    expected = {
        ".mcp.json": {
            "mcpServers": {
                "cops": operator,
                "squad_state": {
                    **launch,
                    "env": {},
                    "tools": ["*"],
                    "x-squad": {"managed": True, "version": "2.0.0", "machineSpecific": False, "source": "pinned"},
                },
            }
        },
        ".cursor/mcp.json": {"mcpServers": {"squad_state": {**launch, "env": {}}}},
        ".copilot/mcp-config.json": {"mcpServers": {"squad_state": launch}},
        ".kiro/settings/mcp.json": {
            "mcpServers": {
                "squad_state": {
                    **launch,
                    "env": {},
                    "disabled": False,
                    "autoApprove": [],
                }
            }
        },
        ".codex/config.toml": {"mcp_servers": {"squad_state": {**launch, "startup_timeout_sec": 60}}},
        "opencode.json": {
            "$schema": "https://opencode.ai/config.json",
            "mcp": {
                "squad_state": {"enabled": True, "type": "local", "command": [launch["command"], *launch["args"]]},
            },
        },
    }
    for relative, projection in expected.items():
        source = (root / relative).read_text(encoding="utf-8")
        actual = tomllib.loads(source) if relative.endswith(".toml") else parse_json(source)
        if json.dumps(actual, sort_keys=True) != json.dumps(projection, sort_keys=True):
            raise ValueError(f"Review MCP server and trust changes in {relative}")


def check_adapters(root: Path) -> None:
    check_mcp(root)
    plan = plan_orchestration_adapters(root)
    plan.apply(check=True)
    specialists = set(plan.expected).difference(OPERATOR_PATHS)
    if len(specialists) != 27 or any(
        b"\nuser-invocable: false\ntools: []\n" not in plan.expected[path] for path in specialists
    ):
        raise ValueError("Expected 27 delegation-only specialists without tools")
    if set((root / ".github/agents").glob("cops-*.agent.md")) != {root / path for path in specialists}:
        raise ValueError("Unexpected Copilot specialist")


def main() -> None:
    check_adapters(ROOT)
    drift = changes(ROOT)
    if drift:
        raise SystemExit("Native manifest drift in " + ", ".join(str(path.relative_to(ROOT)) for path, _ in drift))
    print("Verified MCP projections, four operators, 27 restricted specialists and 46 native manifests.")


if __name__ == "__main__":
    main()
