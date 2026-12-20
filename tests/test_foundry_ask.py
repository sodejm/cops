"""Offline Foundry requests reconcile saved counts without disclosing evidence."""

import json
from pathlib import Path

import pytest

from cops.cli import main
from cops.workflows import foundry_review

FIXTURE = Path(__file__).parents[1] / "cops/pack_assets/inventory/foundry_gates.json"
QUESTION = "Review this saved Foundry report."


def ask(capsys, *args):
    code = main(["ask", *map(str, args), "--json"])
    output = capsys.readouterr()
    assert "private-label" not in output.out + output.err
    assert not output.err
    return code, json.loads(output.out)


@pytest.mark.parametrize(
    "question", [QUESTION, "Summarize my Foundry agent review report", "Check the Foundry report offline"]
)
def test_review(capsys, tmp_path, question):
    document = json.loads(FIXTURE.read_text())
    document["findings"][0]["title"] = "private-label"
    path = tmp_path / "private-label.json"
    path.write_text(json.dumps(document))
    code, result = ask(capsys, question, "--foundry-report", path)
    assert code == 0 and result["evidence_scope"] == "synthetic"
    assert result["reviewed_findings"] == result["outcomes"]["denied_tool_call"] == 1
    assert result["authorization_decisions"] == {"allow": 0, "deny": 1, "not_applicable": 0}
    assert json.loads(path.read_text()) == document


def test_clarify(capsys, monkeypatch):
    args = ("Review this report", "--foundry-report", FIXTURE)
    with monkeypatch.context() as patch:
        patch.setattr(foundry_review, "read_document", lambda path: pytest.fail("premature read"))
        assert ask(capsys, QUESTION)[1]["status"] == "input_required"
        assert ask(capsys, *args)[1]["status"] == "clarification_required"
        assert ask(capsys, *args, "--reply", "cancel")[1]["status"] == "cancelled"
        assert ask(capsys, *args, "--reply", "yes")[1]["status"] == "clarification_required"
        for option in ("--case-id", "--output", "--entra-export", "--run-dir"):
            assert ask(capsys, *args, option, "private-label")[1]["status"] == "invalid_request"
        for query in ("Do not review this report", "Review this Foundry report and assess a sign-in"):
            assert ask(capsys, query, *args[1:], "--reply", "Foundry Agent Review")[1]["status"] == "invalid_request"
    assert ask(capsys, *args, "--reply", "Foundry Agent Review")[1]["status"] == "reviewed"


@pytest.mark.parametrize(
    "changes",
    [
        {"total_scenarios": True},
        {"deny_count": 0},
        {"authorization_decisions": {"allow": 1}},
        {"denied_tool_call_count": 0},
    ],
)
def test_reject_inconsistent(capsys, tmp_path, changes):
    document = json.loads(FIXTURE.read_text())
    document["summary"].update(changes)
    path = tmp_path / "private-label"
    path.write_text(json.dumps(document))
    code, result = ask(capsys, QUESTION, "--foundry-report", path)
    assert code != 0 and result["status"] == "invalid_report"
    assert "outcomes" not in result
