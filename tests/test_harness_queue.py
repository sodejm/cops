"""Squad pickup is a scoped read. Only the workboard grants a claim."""

import unittest

from scripts.agent.harness_queue import EVENTS, select


def task(n, state="ready", run="a", **extra):
    return dict(task_id=f"{run}-issue-{n}", run_id=run, status=state, dependencies=[], **extra)


class QueueTests(unittest.TestCase):
    def test_pickup(self):
        tasks = [task(405, "completed"), task(406, "completed"), task(407, "completed"),
                 task(408), task(409), task(410), task(411), task(405, run="b")]
        for event in EVENTS:
            found = select(tasks, "a", event, True)
            self.assertEqual([(r["issue"], r["role"]) for r in found],
                             [(408, "builder"), (409, "builder"), (410, "builder")])
        self.assertFalse(select(tasks, "a", "timer", True))
        self.assertFalse(select(tasks, "a", "start", False))

    def test_blocked(self):
        for state in ("stale", "running", "blocked", "cancelled"):
            self.assertFalse(select([task(405, state), task(406)], "a", "resume", True))
        self.assertFalse(select([task(405, assigned_agent_id="another")], "a", "start", True))
        self.assertFalse(select([task(411), task(407)], "a", "completion", True))
