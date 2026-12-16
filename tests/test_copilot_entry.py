"""Run the configured Copilot tool over its public stdio transport."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cops.catalog import ROOT
from cops.cli import main
from cops.workflows.detection_quality import STAGES

ASK = "Check whether our Sentinel and Splunk detections catch the bundled cases."
AMBIGUOUS = "Check these detections"
BOTH_BUNDLED = "Both bundled Sentinel and Splunk examples"
# The crash happens before the second evaluation. Both evaluator invocations
# use the real implementation and are counted outside the coordinator process.
TRACE = """
import os, runpy
from pathlib import Path
from cops.workflows import detection_quality as pilot
original = pilot.evaluate
def traced(package, stage):
    if os.getenv('STOP_BEFORE') == stage:
        os._exit(75)
    with Path(os.environ['CALL_LOG']).open('a') as log:
        print(stage, file=log)
    return original(package, stage)
pilot.evaluate = traced
runpy.run_module('cops.copilot', run_name='__main__')
"""


class CopilotClient:
    def __init__(self, state, *, stop=False, trace=False):
        config = json.loads((ROOT / ".mcp.json").read_text())["mcpServers"]["cops"]
        args = config["args"] if not trace else ["-c", TRACE]
        self.process = subprocess.Popen(
            [config["command"], *args],
            cwd=ROOT / config["cwd"],
            env={
                **os.environ,
                "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"],
                "XDG_STATE_HOME": str(state),
                "CALL_LOG": str(state / "calls"),
                "STOP_BEFORE": STAGES[1] if stop else "",
            },
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        self.serial = 0

    def send(self, method, params, *, notification=False):
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notification:
            self.serial += 1
            msg["id"] = self.serial
        self.process.stdin.write(json.dumps(msg) + "\n")
        self.process.stdin.flush()
        if not notification:
            line = self.process.stdout.readline()
            if not line:
                raise EOFError(self.process.wait(timeout=5))
            reply = json.loads(line)
            assert reply["id"] == msg["id"]
            return reply["result"]

    def __enter__(self):
        result = self.send(
            "initialize",
            {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test-chat", "version": "1"}},
        )
        assert result["protocolVersion"] == "2025-11-25"
        self.send("notifications/initialized", {}, notification=True)
        return self

    def __exit__(self, *exc):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        finally:
            self.process.kill()
            self.process.stdout.close()

    def call(self, **arguments):
        reply = self.send("tools/call", {"name": "request", "arguments": arguments})
        return json.loads(reply["content"][0]["text"])


class CopilotTests(unittest.TestCase):
    def test_public_cli_mcp_lists_registered_tools(self):
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        result = subprocess.run(
            [sys.executable, "-m", "cops", "mcp"],
            input=json.dumps(request) + "\n",
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
            cwd=ROOT,
        )
        reply = json.loads(result.stdout)
        self.assertEqual(reply["id"], request["id"])
        registered = json.loads((ROOT / ".mcp.json").read_text())["mcpServers"]["cops"]["tools"]
        self.assertEqual([tool["name"] for tool in reply["result"]["tools"]], registered)

    def test_one_chat_request(self):
        with tempfile.TemporaryDirectory() as raw, CopilotClient(Path(raw)) as chat:
            tools = chat.send("tools/list", {})["tools"]
            self.assertEqual(
                [tool["name"] for tool in tools],
                ["request", "cops.list_skills", "cops.run_skill", "cops.run_flow", "cops.resume"],
            )
            ticket = chat.call(request=ASK)
            self.assertEqual(ticket["status"], "accepted")
            report = chat.call(run_id=ticket["run_id"])
            self.assertEqual(report["status"], "verified")
            self.assertEqual(report["specialist"], "cops-detection-engineer")
            self.assertEqual(report["workbench"], "detection-quality-workbench")
            self.assertEqual(report["skill"], "detection-quality-review")
            self.assertEqual(report["totals"]["evaluated_cases"], 15)
            self.assertEqual(report["totals"]["total_cases"], 18)
            self.assertEqual([s["missing_fields"] for s in report["suites"]], [["IPAddress"], ["ScriptBlockText"]])
            self.assertEqual(
                [[case["case_id"] for case in suite["gaps"]] for suite in report["suites"]],
                [["CASE-BND-MISSING-FIELD", "CASE-BND-NULL-IP"], ["CASE-SPL-BND-MISSING"]],
            )
            self.assertNotIn(raw, json.dumps([ticket, report]))

    def test_clarification_binds_synthetic_review(self):
        with tempfile.TemporaryDirectory() as raw, CopilotClient(Path(raw), trace=True) as chat:
            state = Path(raw)
            clarification = chat.call(request=AMBIGUOUS)
            self.assertEqual(clarification["status"], "clarification_required")
            self.assertEqual(clarification["question"], clarification["message"])
            self.assertEqual(clarification["question"].count("?"), 1)
            self.assertEqual(clarification["options"], [BOTH_BUNDLED, "My own rule data"])
            self.assertEqual(list(state.iterdir()), [])

            ticket = chat.call(request=AMBIGUOUS, reply="Please use both bundled Splunk and Sentinel examples.")
            self.assertEqual(ticket["status"], "accepted")
            self.assertIn("both bundled", ticket["interpretation"])
            self.assertIn("summarize gaps", ticket["first_step"])
            self.assertFalse((state / "calls").exists())
            report = chat.call(run_id=ticket["run_id"])
            self.assertEqual(report["status"], "verified")
            self.assertEqual(report["totals"]["total_cases"], 18)
            self.assertEqual(
                [suite["missing_fields"] for suite in report["suites"]], [["IPAddress"], ["ScriptBlockText"]]
            )
            self.assertEqual(len({suite["receipt_digest"] for suite in report["suites"]}), 2)
            self.assertEqual((state / "calls").read_text().splitlines(), list(STAGES))

    def test_other_replies_leave_suites_unstarted(self):
        with tempfile.TemporaryDirectory() as raw, CopilotClient(Path(raw), trace=True) as chat:
            for reply in (
                "Sentinel only",
                "My own rule data",
                "Do not use both bundled Sentinel and Splunk examples",
                BOTH_BUNDLED + " and deploy them",
            ):
                with self.subTest(reply=reply):
                    result = chat.call(request=AMBIGUOUS, reply=reply)
                    self.assertEqual(result["status"], "input_required")
                    self.assertNotIn("question", result)
            self.assertEqual(chat.call(reply=BOTH_BUNDLED)["status"], "failed")
            self.assertEqual(chat.call(request=AMBIGUOUS, reply=BOTH_BUNDLED, run_id="0" * 32)["status"], "failed")
            self.assertEqual(
                chat.call(request="Do not check these detections", reply=BOTH_BUNDLED)["status"],
                "clarification_required",
            )
            self.assertEqual(list(Path(raw).iterdir()), [])

    def test_workspace_registration(self):
        for adapter in (
            ".github/agents/cops.agent.md",
            ".github/agents/squad.agent.md",
            ".github/copilot-instructions.md",
        ):
            self.assertIn("cops/request", (ROOT / adapter).read_text())
        for adapter in (
            ".github/copilot-instructions.md",
            ".github/agents/cops.agent.md",
            ".claude/agents/cops-orchestrator.md",
            ".codex/agents/cops-orchestrator.toml",
            ".cursor/agents/cops-orchestrator.md",
            "agents/profiles/cops-orchestrator.agent.md",
        ):
            instructions = (ROOT / adapter).read_text()
            self.assertIn("operator’s verbatim answer in `reply`", instructions, adapter)
            self.assertIn("`input_required`", instructions, adapter)
        config = json.loads((ROOT / ".mcp.json").read_text())["mcpServers"]["cops"]
        self.assertEqual(
            config["tools"], ["request", "cops.list_skills", "cops.run_skill", "cops.run_flow", "cops.resume"]
        )
        profile = (ROOT / ".github/agents/cops.agent.md").read_text()
        for tool in config["tools"]:
            self.assertIn(f"cops/{tool}", profile)
        self.assertIn("squad_state", json.loads((ROOT / ".mcp.json").read_text())["mcpServers"])
        default_agent = json.loads((ROOT / ".vscode/settings.json").read_text())["chat.newSession.defaultMode"]
        agent_file = ROOT / ".github/agents" / (default_agent.lower() + ".agent.md")
        self.assertIn("cops/request", agent_file.read_text())
        with tempfile.TemporaryDirectory() as raw, CopilotClient(Path(raw)) as chat:
            self.assertEqual([tool["name"] for tool in chat.send("tools/list", {})["tools"]], config["tools"])

    def test_interrupted_chat_resumes(self):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            with CopilotClient(state, stop=True, trace=True) as first:
                ticket = first.call(request=ASK)
                run_id = ticket["run_id"]
                self.assertFalse((state / "calls").exists())
                with self.assertRaisesRegex(EOFError, "75"):
                    first.call(run_id=run_id)
            self.assertEqual((state / "calls").read_text().splitlines(), list(STAGES[:1]))
            with CopilotClient(state, trace=True) as reopened:
                result = reopened.call(run_id=run_id)
                self.assertEqual([s["disposition"] for s in result["suites"]], ["reused", "evaluated"])
                replay = reopened.call(run_id=run_id)
                self.assertEqual([s["disposition"] for s in replay["suites"]], ["reused", "reused"])
                self.assertEqual(
                    [s["receipt_digest"] for s in result["suites"]], [s["receipt_digest"] for s in replay["suites"]]
                )
            self.assertEqual((state / "calls").read_text().splitlines(), list(STAGES))

    def test_chat_boundaries(self):
        with tempfile.TemporaryDirectory() as raw, CopilotClient(Path(raw)) as chat:
            for request in ("Do not " + ASK, ASK + " Also deploy them.", "Resume my review."):
                self.assertEqual(chat.call(request=request)["status"], "clarification_required")
            for args in ({"run_id": "../another-run"}, {"run_id": "0" * 32}, {"request": ASK, "run_id": "0" * 32}, {}):
                self.assertEqual(chat.call(**args)["status"], "failed")
            self.assertEqual(list(Path(raw).rglob("checkpoint.sqlite3")), [])
            one, two = chat.call(request=ASK), chat.call(request=ASK)
            self.assertNotEqual(one["run_id"], two["run_id"])
            self.assertEqual(chat.call(run_id=one["run_id"])["run_id"], one["run_id"])


def test_cli_ask_keeps_original_query_on_reply(tmp_path, capsys):
    run_dir = tmp_path / "review"
    arguments = ["ask", AMBIGUOUS, "--run-dir", str(run_dir), "--json"]
    assert main(arguments) == 2
    clarification = json.loads(capsys.readouterr().out)
    assert clarification["status"] == "clarification_required"
    assert clarification["question"].count("?") == 1
    assert main([*arguments, "--reply", "My own rule data"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "input_required"
    assert not run_dir.exists()
    assert main([*arguments, "--reply", BOTH_BUNDLED]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "verified"
    assert result["totals"]["total_cases"] == 18
    assert len({suite["receipt_digest"] for suite in result["suites"]}) == 2
