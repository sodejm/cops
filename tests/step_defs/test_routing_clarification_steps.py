"""Executable acceptance criteria for routing clarification."""

from pytest_bdd import scenarios, then, when

from cops.routing import route_request

scenarios("../../specs/features/routing_clarification.feature")


@when("I ask for help with a pull request diff and no stated goal", target_fixture="decision")
def vague_diff_request():
    return route_request("Can you look at this pull request diff?")


@then("the router asks for the desired outcome and identifies the application security specialist and its tool")
def clarify_source_diff(decision):
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None
    assert decision.clarification["question"] == "Which security concern should I focus on in the patch?"
    (option,) = decision.clarification["options"]
    assert option["specialist_id"] == "cops-appsec-engineer"
    assert option["tools"] == ["python3 -m cops assess application_security"]
    assert option["required_permissions"] == ["read_supplied_local_evidence"]
    assert option["interactive_authorization_required"] is False


@when("I request a high-confidence Sentinel query review with a source diff as input", target_fixture="decision")
def conflicting_input():
    return route_request(
        "Review this Microsoft Sentinel KQL query for high ingestion cost",
        input_kinds=("source-diff",),
    )


@then("the router asks which outcome to prioritize without selecting a specialist")
def clarify_conflicting_input(decision):
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None
    assert decision.clarification["question"] == "Which outcome should the review prioritize?"
    assert [option["specialist_id"] for option in decision.clarification["options"]] == [
        "cops-sentinel-kql-engineer",
        "cops-appsec-engineer",
    ]


@when("I ask for help planning a threat hunt", target_fixture="decision")
def shared_planning_request():
    return route_request("Help me plan a threat hunt.")


@then("the router asks about the outcome and evidence and offers both planning reviewers")
def clarify_shared_planning(decision):
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None
    assert decision.clarification["question"] == "What outcome do you want, and what kind of evidence do you have?"
    assert {option["specialist_id"] for option in decision.clarification["options"]} == {
        "cops-sentinel-kql-engineer",
        "cops-threat-hunter",
    }


@when("I select the incident response specialist without a routing receipt", target_fixture="decision")
def select_incident_responder():
    return route_request("cops-incident-responder")


@then("the router proposes incident timeline, impact, and evidence review roles for the supplied records")
def propose_incident_review(decision):
    assert decision.status == "routed"
    plan = decision.triad_plan
    assert plan is not None
    assert "incident" in plan.primary.review_focus
    assert "impact" in plan.skeptic.review_focus
    assert "chain of custody" in plan.auditor.review_focus
    assert len({member.specialist_id for member in (plan.primary, plan.skeptic, plan.auditor)}) == 3
    assert "no execution access" in plan.handoff_steps[-1]


@when("I ask if our rules missed any test cases but supply a source diff", target_fixture="decision")
def comparison_with_diff():
    return route_request("Did our rules miss any test cases?", input_kinds=("source-diff",))


@then("the router asks which outcome to prioritize without selecting a comparison specialist")
def clarify_comparison(decision):
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None
    assert decision.clarification["question"] == "Which outcome should the review prioritize?"
