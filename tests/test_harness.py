"""Exercise the public CLI against real temporary project layouts."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cops.skill_install import SKILLS


class HarnessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.project = Path(temp.name).resolve()

    def run_cli(self, *args, status=0):
        result = subprocess.run(
            [sys.executable, "-m", "cops", "harness", *args, "--json"],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(status, result.returncode, result.stderr)
        return json.loads(result.stdout)

    def test_sync(self):
        args = ("--all", "--root", self.project)
        self.assertEqual(6, len(self.run_cli("list")["clients"]))
        self.assertTrue(self.run_cli("diff", *args)["drift"])
        self.assertEqual([], list(self.project.iterdir()))
        first = self.run_cli("sync", *args)
        self.assertEqual(2, len(first["layouts"]))
        for path in (".claude/skills", ".agents/skills"):
            self.assertEqual(38, len(list((self.project / path).glob("*/SKILL.md"))))
        second = self.run_cli("sync", *args)
        self.assertFalse(any(row["installed"] for row in second["layouts"]))
        self.assertFalse(self.run_cli("check", *args)["drift"])
        self.assertEqual(6, len(self.run_cli("detect", "--root", self.project)["candidates"]))

    def test_conflict(self):
        local = self.project / ".claude/skills" / SKILLS[0].name / "SKILL.md"
        local.parent.mkdir(parents=True)
        local.write_text("owned by user")
        self.run_cli("sync", "--all", "--root", self.project, status=1)
        self.assertEqual("owned by user", local.read_text())
        self.assertFalse((self.project / ".agents").exists())

    def test_links_and_unknown_clients(self):
        (self.project / ".agents").symlink_to(self.project)
        self.run_cli("sync", "--client", "devin", "--root", self.project, status=1)
        self.assertFalse((self.project / "skills").exists())

    def test_second_layout_failure_rolls_back_first(self):
        import shutil

        from cops.harness import TARGETS
        from cops.skill_install import SkillInstallError, install_layouts

        move = shutil.move

        def interrupt(source, destination):
            if ".claude" in destination.parts:
                raise OSError("fixture")
            return move(source, destination)

        with patch("cops.skill_install.shutil.move", side_effect=interrupt):
            with self.assertRaises(SkillInstallError):
                install_layouts(TARGETS, self.project)
        self.assertFalse(list(self.project.rglob("SKILL.md")))

    def test_legacy(self):
        for folder in (".github", ".cursor", ".opencode", ".agent"):
            old = self.project / folder / "skills" / SKILLS[0].name
            old.mkdir(parents=True)
            for action in ("check", "sync"):
                failure = self.run_cli(action, "--all", "--root", self.project, status=1)
                self.assertIn("Legacy skill conflicts", failure["error"])
                self.assertFalse((self.project / ".claude").exists())
                self.assertFalse((self.project / ".agents").exists())
            old.rmdir()

    def test_junction(self):
        from cops.skill_install import SkillInstallError, install_layouts

        with patch.object(Path, "is_junction", lambda path: path.name == ".agents"):
            with self.assertRaises(SkillInstallError):
                install_layouts(["claude", "copilot"], self.project)
        self.assertEqual([], list(self.project.iterdir()))

    def test_detect_excludes_junctions(self):
        import argparse
        import io

        from cops.harness import command

        (self.project / ".agents/skills").mkdir(parents=True)
        (self.project / ".claude/skills").mkdir(parents=True)
        args = argparse.Namespace(operation="detect", root=self.project, json=True)
        with patch.object(Path, "is_junction", lambda path: path.name == ".agents"):
            with patch("sys.stdout", new_callable=io.StringIO) as out:
                self.assertEqual(0, command(args, self.project))
        self.assertEqual(["claude"], json.loads(out.getvalue())["candidates"])
