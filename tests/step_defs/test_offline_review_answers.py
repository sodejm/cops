"""Check the evidence boundaries of separate local review requests."""

import json
from pathlib import Path

from pytest_bdd import given, scenario, then, when

from cops.cli import main


@scenario("../../specs/features/offline_review_answers.feature", "Review three separate synthetic inputs")
def test_review_answers(request):
    """Each review must state only what its inputs support."""
    assert len(request.getfixturevalue("answers")) == 3


@given(
    "the bundled detection cases, conflicting sign-in export and saved Foundry report", target_fixture="requests_local"
)
def requests_local(tmp_path):
    root = Path(__file__).resolve().parents[2]
    return [
        ["Review both bundled Detection Quality fixture sets and summarize the gaps.", "--run-dir", tmp_path / "run"],
        [
            "Was this sign-in unusual?",
            "--entra-export",
            root / "tests/fixtures/soc_case/redacted_entra_conflict.json",
            "--output",
            tmp_path / "case",
            "--case-id",
            "case-synthetic",
        ],
        [
            "Review this saved Foundry report",
            "--foundry-report",
            root / "cops/pack_assets/inventory/foundry_gates.json",
        ],
    ]


@when("I ask for each review separately", target_fixture="answers")
def answers(requests_local, capsys):
    results = []
    for request in requests_local:
        assert main(["ask", *map(str, request), "--json"]) == 0
        results.append(json.loads(capsys.readouterr().out))
    return results


@then("the detection answer accounts for every case without counting gaps as nonmatches")
def detection(answers):
    suites = answers[0]["suites"]
    assert len({c["case_id"] for s in suites for c in s["case_results"]}) == 18
    assert [(s["matches"], s["nonmatches"]) for s in suites] == [(4, 5), (3, 3)]
    assert answers[0]["totals"]["schema_error_cases"] == 3


@then("the sign-in answer preserves conflicts and leaves integrity unverified")
def investigation(answers):
    assert "conflicts:" in answers[1]["answer"]
    assert "integrity remain unverified" in answers[1]["verification_scope"]


@then("the Foundry answer reconciles the recorded denial without returning findings")
def foundry(answers):
    result = answers[2]
    assert result["authorization_decisions"]["deny"] == result["outcomes"]["denied_tool_call"] == 1
    assert "findings" not in result
