"""Keep a clear stop instruction or undecided task ahead of topical scoring."""

import pytest

from cops.routing import route_request
from cops.routing.cli import render_decision


def _decide(query: str):
    """Check the deterministic path even when a provider is configured."""
    calls = []

    def classify(request):
        calls.append(request)
        return None

    result = route_request(
        query,
        optional_classifier=classify,
        classifier_model="test",
        classifier_deadline_ms=500,
        classifier_token_budget=20,
    )
    assert not calls
    assert result.status == "clarification_required"
    assert result.primary_profile is None
    assert result.triad_plan is None
    assert not result.recommended_skills
    assert result.clarification
    return result


@pytest.mark.parametrize(
    "query",
    [
        "Write a Kusto query to count orders by day. Please cancel that request.",
        "The auditor is away. Don't prepare any assessment yet.",
        "Leave this login export unopened until we agree on the date range.",
        "Please set that aside until our manager replies.",
        "The mock drill is over. No recommendations today.",
        "Scratch the alert review. It was the wrong file.",
        "I was thinking about the old grants, but hold it.",
        "Hold off on assessing our logging plan.",
        "Skip assessing roles for now.",
        "Stop the record review and wait for the next export.",
        "We will leave those login rows untouched.",
        "I'm withdrawing my request to check the permissions.",
        "Please leave the query blank.",
        "Check my sign-in alert. Never mind.",
        "Please hold off. Review my Microsoft Sentinel rule. Never mind.",
    ],
)
def test_stand_down_has_no_assignment_or_prompt(query, capsys):
    """An explicit withdrawal ends the conversation until the user restarts it."""
    result = _decide(query)
    assert not result.clarification["options"]
    assert not result.ranked_candidates
    assert "?" not in result.clarification["question"]
    assert result.clarification["free_word_reply"] == "No reply is needed."
    assert not any(result.next_steps["you_provide"].values())
    render_decision(result, details=True)
    output = capsys.readouterr().out
    assert "No reply is needed." in output
    assert "?" not in output


@pytest.mark.parametrize(
    ("query", "parts"),
    [
        ("We are still deciding whether to review retention or audit evidence.", ("coverage", "evidence")),
        ("We might want a weekly count or to reconstruct individual events.", ("trend", "reconstruct")),
        ("We are debating whether to write a KQL chart or review the logging design.", ("query", "coverage")),
        (
            "Write a Kusto query to count alerts per day. Or do we want an assessment of the missing logs? "
            "We haven't settled on the next step.",
            ("query", "log"),
        ),
        (
            "We still haven't decided whether to graph the alert totals or to check rule quality against labels.",
            ("trend", "rule"),
        ),
        (
            "We're still deciding whether to examine access grants or check the audit evidence.",
            ("access", "evidence"),
        ),
        (
            "This sample has two verdict columns. Nobody knows which is the reviewer label.",
            ("column",),
        ),
        (
            "Can you check the evidence? We have not included the acceptance criterion.",
            ("requirement",),
        ),
        (
            "We have two login exports and can't tell which one is current.",
            ("input",),
        ),
    ],
)
def test_named_decision_before_recommendation(query, parts):
    """Ask for the deciding choice instead of selecting the most prominent topic."""
    question = _decide(query).clarification["question"].lower()
    assert question.endswith("?")
    assert all(term in question for term in parts)


@pytest.mark.parametrize(
    ("query", "owner"),
    [
        ("Review my Microsoft Sentinel rule. Don't include any names.", "cops-sentinel-kql-engineer"),
        ("Review my Microsoft Sentinel rule for syntax or spelling.", "cops-sentinel-kql-engineer"),
        ("Check my unusual login. Leave personal names blank.", "cops-soc-analyst"),
    ],
)
def test_limits_on_the_answer_are_not_withdrawals(query, owner):
    """Answer constraints and questions about cancellation still have a goal."""
    result = route_request(query)
    assert result.primary_profile and result.primary_profile.id == owner


def test_question_about_cancellation_keeps_the_goal_visible():
    """A question about whether to stop still has a subject to clarify."""
    result = route_request("Review my sign-in alert to determine whether we should cancel the investigation.")
    assert result.clarification
    assert result.clarification["question"].endswith("?")
    assert [o["specialist_id"] for o in result.clarification["options"]] == ["cops-soc-analyst"]


def test_different_files_can_be_compared():
    """The difference can be the point of a request, rather than a missing choice."""
    from cops.routing._boundaries import unsettled_question

    assert not unsettled_question("Compare these two exports with different headers for me.")


@pytest.mark.parametrize(
    "condition",
    [
        "If we load a different file, cancel that request.",
        "Please stop the assessment in case the numbers change.",
        "Unless the auditor needs it, please set it aside.",
        "Hold off when the manager returns.",
    ],
)
def test_conditional_stop_preserves_an_independent_request(condition):
    """Keep future decisions distinct from an immediate instruction to stop."""
    result = route_request(f"Review my Microsoft Sentinel rule. {condition}")
    assert result.primary_profile and result.primary_profile.id == "cops-sentinel-kql-engineer"


@pytest.mark.parametrize(
    "stop",
    [
        "Forget my earlier request to prepare the schedule.",
        "That memo I requested is no longer needed.",
        "Drop this.",
        "Forget the summary I asked for.",
        "I'm calling off the assessment.",
        "I take back my request.",
        "We no longer want that summary.",
        "I don't need the worksheet anymore.",
        "Don't work on the report after all.",
        "Disregard my last note asking for the report.",
        "No action needed.",
        "Cancel it.",
        "Please leave it alone.",
        "Call off the comparison.",
        "The summary I asked for is cancelled.",
    ],
)
def test_clear_retraction_is_terminal(stop):
    """Even a strong complete request can be withdrawn by a later sentence."""
    result = _decide(f"Review my Microsoft Sentinel rule. {stop}")
    assert not result.ranked_candidates
    assert "?" not in result.clarification["question"]


@pytest.mark.parametrize(
    "message",
    [
        "We no longer need the old form. Please review my Microsoft Sentinel rule.",
        "Review my Microsoft Sentinel rule. Disregard spelling errors.",
        "Review my Microsoft Sentinel rule. Don't cancel it.",
        "Review my Microsoft Sentinel rule. I take back my suggested deadline.",
        "Review my Microsoft Sentinel rule. Omit any ticket that is no longer needed.",
        "Review my Microsoft Sentinel rule. No action needed on the archive.",
        "Review my Microsoft Sentinel rule. Drop the first two lines.",
        "Review my Microsoft Sentinel rule. Ignore the footnote.",
        "Review my Microsoft Sentinel rule. We no longer need the extra column.",
    ],
)
def test_task_survives_ancillary_instruction(message):
    """Scope reductions and unrelated status notes can accompany a request."""
    decision = route_request(message)
    assert decision.primary_profile and decision.primary_profile.id == "cops-sentinel-kql-engineer"
