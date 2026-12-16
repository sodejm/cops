"""Distinguish an analyst's requested decision from the vocabulary in the input."""

import pytest

from cops.routing import route_request


@pytest.mark.parametrize(
    ("request_text", "owner"),
    [
        ("Which rule version missed fewer marked cases in our review?", "detection-engineer"),
        ("Which version of the calendar rule missed fewer of the overdue items?", "detection-engineer"),
        ("We need evidence the records were signed off before the changes took effect.", "compliance-auditor"),
        ("Judge whether the packet backs up our claim of timely approval.", "compliance-auditor"),
        ("Translate this rollup into a Kusto query. It groups the totals by week.", "sentinel-kql-engineer"),
        ("Can you translate the summary into a KQL query? It groups by store.", "sentinel-kql-engineer"),
        ("Design timestamp conventions for the app so delays don't lead to misleading records.", "logging-architect"),
        ("How often was the warning a false alarm in the labelled alerts?", "detection-engineer"),
        ("Compare the false alarm count across the two sets of labeled alerts.", "detection-engineer"),
        ("Calculate precision and recall for the notices in this test report.", "detection-engineer"),
        ("Of the exceptions in the exercise, what fraction did our detector catch?", "detection-engineer"),
        ("Is the alert from this morning a false alarm?", "soc-analyst"),
        ("Do the logins on my account fit the usual pattern for this time of day?", "soc-analyst"),
        ("Which alert should I look at first based on this summary?", "soc-analyst"),
        ("Please walk me through the sequence of logins for the last hour.", "soc-analyst"),
        ("Use the tabletop notes to plan our updates and coordinate the response.", "incident-responder"),
        ("For this interruption, lay out an update schedule for the team.", "incident-responder"),
        ("Draft the response timeline for the exercise, including lessons learned.", "incident-responder"),
        ("Can the same employee submit and approve orders under these roles?", "identity-specialist"),
        ("Who still has permission to sign off purchases after a transfer?", "identity-specialist"),
        ("Show what I can actually change with the assigned roles.", "identity-specialist"),
        ("Design an event record without including the customer's details.", "logging-architect"),
        ("Suggest a way to link log records across all the services.", "logging-architect"),
        ("What details should our booking service write to its audit log?", "logging-architect"),
        ("Which events should the application keep for later review?", "logging-architect"),
        ("Is one example enough to prove compliance with the policy?", "compliance-auditor"),
        ("Please judge whether our evidence backs up the claim in the audit packet.", "compliance-auditor"),
        ("Does the audit file establish that shipping approvals were recorded?", "compliance-auditor"),
        ("Translate this weekly total into a Kusto query for the workshop.", "sentinel-kql-engineer"),
    ],
)
def test_evidence_question_selects_owner(request_text: str, owner: str) -> None:
    """Require both an applicable subject and an expressed decision."""
    result = route_request(request_text)
    assert result.status == "routed"
    assert result.primary_profile and result.primary_profile.id == f"cops-{owner}"


@pytest.mark.parametrize(
    "request_text",
    [
        "Translate the notes for converting totals into a Kusto query for the workshop into French.",
        "I need evidence the cat was fed yesterday.",
        "Write a school rule about missed deadlines.",
        "We revised the cover of a training packet. Do you like the design?",
        "How often does my alarm clock ring?",
        "Design timestamp conventions for the printed party invitations.",
        "Which version of the game rule should I use?",
        "Don't design timestamp conventions for the app.",
        "Translate this summary into a Kusto query. Actually, translate it into Italian.",
        "Translate this Kusto query for the workshop into French.",
        "The minutes say our analyst will measure the false alarm count in the labeled alerts.",
        "The review asked how often the detector was right.",
        "What is the definition of precision and recall?",
        "I know the roles in the school play. Who should I contact?",
        "How many calendar events should the class keep?",
        "Write an update schedule for the summer newsletter.",
        "What details should we put on the audit team calendar?",
        "Please leave this alert alone. It was a false alarm.",
        "Which events should we attend this spring?",
        "We have an audit file. Can you proofread the cover?",
        "Is one person enough to coordinate the class?",
        "Without instructions, design a log record.",
        "Do not design a new event record without including the time.",
        "Can we discuss the new alert format? No analysis yet.",
    ],
)
def test_unrelated_intent_or_context_without_request(request_text: str) -> None:
    """Incidental terminology and withdrawn tasks do not qualify as requests."""
    result = route_request(request_text)
    assert result.status == "clarification_required"
    assert result.primary_profile is None
