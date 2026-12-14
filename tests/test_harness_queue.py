"""Squad pickup is a scoped read. Only the workboard grants a claim."""

import json
import subprocess
import sys
import tempfile
import unittest

from scripts.agent.harness_queue import BOARD, EVENTS, select


def task(n, state="ready", run="a", **extra):
    return dict(task_id=f"{run}-issue-{n}", run_id=run, status=state, dependencies=[], **extra)


class QueueTests(unittest.TestCase):
    def test_pickup(self):
        tasks = [
            task(405, "completed"),
            task(406, "completed"),
            task(407, "completed"),
            task(408),
            task(409),
            task(410),
            task(411),
            task(405, run="b"),
        ]
        for event in EVENTS:
            found = select(tasks, "a", event, True)
            self.assertEqual(
                [(r["issue"], r["role"]) for r in found], [(408, "builder"), (409, "builder"), (410, "builder")]
            )
        self.assertFalse(select(tasks, "a", "timer", True))
        self.assertFalse(select(tasks, "a", "start", False))

    def test_blocked(self):
        for state in ("stale", "running", "blocked", "cancelled"):
            self.assertFalse(select([task(405, state), task(406)], "a", "resume", True))
        self.assertFalse(select([task(405, assigned_agent_id="another")], "a", "start", True))
        self.assertFalse(select([task(411), task(407)], "a", "completion", True))

    def test_contention(self):
        with tempfile.TemporaryDirectory() as temp:

            def board(*args, check=True):
                return subprocess.run(
                    [sys.executable, str(BOARD), "--cwd", temp, "--db", temp + "/board.sqlite3", "--json", *args],
                    cwd=temp,
                    capture_output=True,
                    text=True,
                    check=check,
                )

            def ready():
                status = json.loads(board("status", "--run-id", "a").stdout)
                return select(status["tasks"], "a", "start", True)

            board("run", "start", "--run-id", "a", "--title", "Fixture")
            key = "a-issue-405"
            board(
                "task",
                "add",
                "--run-id",
                "a",
                "--task-id",
                key,
                "--goal",
                "Fixture",
                "--scope",
                "temporary",
                "--title",
                "Fixture",
                "--inputs-json",
                '["fixture"]',
                "--expected-output",
                "result",
                "--acceptance-json",
                '["fixture"]',
                "--model",
                "gpt-6.2-sol",
                "--effort",
                "high",
            )
            self.assertEqual([{"issue": 405, "role": "lead", "task_id": key}], ready())
            claim = ("task", "claim", "--task-id", key, "--agent-id")
            board(*claim, "first")
            self.assertNotEqual(0, board(*claim, "second", check=False).returncode)
            self.assertEqual([], ready())
