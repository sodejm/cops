"""Check the development-only projections and trust boundaries."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class SourceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.project = Path(temp.name)

    def test_projection(self):
        from scripts.agent.check_harnesses import check_adapters
        from scripts.agent.native_manifests import changes

        check_adapters(ROOT)
        self.assertEqual([], changes(ROOT))

    def test_permissions(self):
        from scripts.agent.check_harnesses import check_mcp

        for name in (
            ".mcp.json",
            ".copilot/mcp-config.json",
            ".cursor/mcp.json",
            ".kiro/settings/mcp.json",
            ".codex/config.toml",
            "opencode.json",
        ):
            (self.project / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, self.project / name)
        check_mcp(self.project)
        path = self.project / ".mcp.json"
        original = path.read_text()
        path.write_text(original.replace('"tools":', '"tools": [], "tools":', 1))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            check_mcp(self.project)
        path.write_text(original)
        for relative, server, key, value in (
            (".mcp.json", "cops", "tools", ["*"]),
            (".cursor/mcp.json", "squad_state", "command", "other"),
            (".kiro/settings/mcp.json", "squad_state", "autoApprove", ["*"]),
            (".copilot/mcp-config.json", "squad_state", "env", {"TOKEN": "fixture"}),
        ):
            path = self.project / relative
            original = path.read_bytes()
            config = json.loads(original)
            config["mcpServers"][server][key] = value
            path.write_text(json.dumps(config))
            with self.assertRaises(ValueError):
                check_mcp(self.project)
            path.write_bytes(original)

    def test_drift(self):
        from scripts.agent.native_manifests import changes

        for source in ROOT.glob("plugins/*/*/plugin.json"):
            for prefix in ("", ".claude-plugin", ".codex-plugin"):
                path = source.parent / prefix / "plugin.json"
                target = self.project / path.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)
        with patch.object(Path, "is_junction", lambda path: path.name == ".claude-plugin"):
            with self.assertRaisesRegex(ValueError, "Linked plugin path"):
                changes(self.project)
        original = target.read_bytes()
        target.write_text("{}")
        pending = changes(self.project)
        self.assertEqual([target], [path for path, _ in pending])
        self.assertEqual("{}", target.read_text())
        self.assertEqual(json.loads(original), json.loads(pending[0][1]))
        target.unlink()
        target.symlink_to(source)
        with self.assertRaises(ValueError):
            changes(self.project)
