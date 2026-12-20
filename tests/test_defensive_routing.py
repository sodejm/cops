"""Regression examples for advisory routing. These exposed prompts cannot qualify a blind run."""

import pytest

from cops.routing import RoutingDecision, route_request


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Ransomware is spreading on our file server", {"cops-incident-responder"}),
        ("Someone logged in from a country we do not operate in", {"cops-soc-analyst"}),
        ("I think we got phished, what do I do?", {"cops-soc-analyst", "cops-incident-responder"}),
        ("Write a Sentinel detection for password spraying", {"cops-sentinel-kql-engineer"}),
        ("Which of our Entra apps have too many permissions?", {"cops-identity-specialist"}),
        ("Our shared files are being encrypted. What should we do?", {"cops-incident-responder"}),
        ("Did someone sign in from overseas?", {"cops-soc-analyst"}),
        ("An employee clicked a suspicious link, what now?", {"cops-soc-analyst", "cops-incident-responder"}),
    ],
)
def test_defensive_advice_in_shortlist(question: str, expected: set[str]) -> None:
    """A direct recommendation must be correct. A clarification can keep two plausible leads."""
    decision = route_request(question)
    if decision.status == "routed":
        assert decision.primary_profile is not None
        assert decision.primary_profile.id in expected
    else:
        assert decision.status == "clarification_required"
        assert expected.intersection(candidate.profile.id for candidate in decision.ranked_candidates[:2])


@pytest.mark.parametrize(
    "question",
    [
        "Who logged the ticket?",
        "Can you help?",
        "Which country is that?",
        "The file server",
        "Do not triage a suspicious sign-in. I am withdrawing that request.",
        "Why did this alert fire on my kitchen timer when I had switched it off?",
        "Nobody clicked a suspicious link. We do not need any incident response.",
        "Please explain the word ransomware in my vocabulary list.",
    ],
)
def test_ambiguous_fragment_still_needs_context(question: str) -> None:
    """Unrelated fragments must not select a specialist."""
    assert route_request(question).status == "clarification_required"


@pytest.mark.parametrize(
    ("question", "specialist"),
    [
        ("Can you look at my sign-in records?", "cops-soc-analyst"),
        ("What can you tell from this login export?", "cops-soc-analyst"),
        ("Look over the sign-in activity for my handoff", "cops-soc-analyst"),
        ("Does the attached sign-in evidence suggest anything unusual?", "cops-soc-analyst"),
        ("Please check this security incident report", "cops-incident-responder"),
        ("Can you help with our ransomware report?", "cops-incident-responder"),
    ],
)
def test_evidence_clarification_offers_relevant_choice(question: str, specialist: str) -> None:
    """Recognizable evidence can narrow the question without selecting a specialist."""
    decision = route_request(question)
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None
    assert decision.clarification
    (option,) = decision.clarification["options"]
    assert option["specialist_id"] == specialist
    assert "redacted" in option["suggested_input"]


@pytest.mark.parametrize("question", ["Please check this export", "Can you look at this report?", "Help with this CSV"])
def test_generic_file_never_suggests_an_investigation(question: str) -> None:
    """A format or file alone cannot imply a sign-in or incident review."""
    decision = route_request(question)
    assert decision.status == "clarification_required"
    assert decision.clarification and not decision.clarification["options"]


@pytest.mark.parametrize(
    "question",
    [
        "Please skip all analysis of the attached sign-in logs. That task is cancelled.",
        "Hold off on reviewing suspicious activity in Entra sign-in records until further notice.",
        "Write an incident report after a slippery-floor accident in the school cafeteria.",
        "I no longer want help triaging the sign-in alert. No action, please.",
        "Do not review my login export.",
        "Can you check these sign-in records? Never mind.",
        "Check these sign-in records. No action, please.",
        "Skip the sign-in alert.",
        "Review this sign-in alert. Cancel.",
        "Could you please stop the investigation of this sign-in alert?",
        "Check my login alert and can you cancel the review?",
        "I want you to cancel the review of my sign-in alert.",
        "Review my login alert and then cancel the investigation.",
        "The review of this sign-in alert is cancelled.",
        "Review my sign-in alert to see if we should cancel. Never mind.",
        "Please cancel the review of this security incident report.",
    ],
)
def test_no_inferred_choice_without_a_review_goal(question: str) -> None:
    """A withdrawn request or unrelated report must not prompt for more evidence."""
    decision = route_request(question)
    assert decision.status == "clarification_required"
    assert decision.clarification and not decision.clarification["options"]


@pytest.mark.parametrize(
    "question",
    [
        "Do not coordinate incident recovery. Our exercise was canceled.",
        "Please don't start incident recovery.",
        "I have the incident recovery document. Would you like to know which section?",
        "Here is our incident recovery plan.",
    ],
)
def test_recovery_topic_is_not_a_request(question: str) -> None:
    """A matching topic cannot override withdrawal or turn a file mention into an assignment."""
    decision = route_request(question)
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None
    assert decision.clarification and not decision.clarification["options"]
    assert decision.triad_plan is None


@pytest.mark.parametrize(
    "question",
    [
        "How should we coordinate incident recovery?",
        "I have the incident recovery document. Please review the recovery steps.",
        "Coordinate incident recovery for an office we do not usually staff.",
    ],
)
def test_explicit_recovery_request_still_routes(question: str) -> None:
    """An incidental negative or an attached document can accompany a real request."""
    decision = route_request(question)
    assert decision.primary_profile and decision.primary_profile.id == "cops-incident-responder"


@pytest.mark.parametrize(
    "question",
    [
        "Can you look at this sign-in alert? Do not include personal data.",
        "Can you look at this sign-in alert for an employee who no longer works here?",
        "Please check this sign-in alert. Skip personal details.",
        "Do not include identifiers when reviewing this sign-in alert.",
        "Can you check this sign-in alert and tell me whether to stop the investigation?",
        "Review my sign-in alert to determine whether we should cancel the investigation.",
        "Review the login alert and advise if we should skip the review.",
        "Should we stop the investigation of this sign-in alert?",
        "Check this login alert and tell me whether the review was cancelled.",
        "Check this sign-in alert to see if we need to cancel.",
        "Can you check my sign-in alert to decide whether to skip my login export?",
        "Review the sign-in alert from the cancelled meeting.",
        "Do not cancel the review of my sign-in alert.",
        "Review my sign-in alert and do not skip the investigation.",
        "Please don't withdraw the review of my login alert.",
        "Check this sign-in alert. If it is a false positive, stop the investigation.",
        "Check this sign-in alert. If the owner confirms, then cancel the review.",
        "Check this sign-in alert and if it is routine, please stop the investigation.",
        "When we have a verdict, stop the review of this sign-in alert.",
        "Review this login alert. Unless it is suspicious, skip the review.",
        "Check this login alert. Cancel the review only if it is routine.",
        "Review this login alert. Stop the investigation when the owner replies.",
        "Check this sign-in alert. If it is routine, document it and stop the review.",
        "Check my sign-in records. Don’t stop reviewing.",
    ],
)
def test_context_does_not_withdraw_evidence(question: str) -> None:
    """A privacy constraint or account detail leaves the review goal intact."""
    decision = route_request(question)
    assert decision.status == "clarification_required"
    assert decision.clarification
    assert [item["specialist_id"] for item in decision.clarification["options"]] == ["cops-soc-analyst"]


@pytest.mark.parametrize("question", ["Here is our incident recovery plan.", "Please cancel incident recovery."])
def test_paused_inference_retains_declared_evidence(question: str) -> None:
    """An explicit document category can guide a question without authorizing an assignment."""
    decision = route_request(question, input_kinds=("policy-document",))
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None and decision.triad_plan is None
    assert decision.clarification
    (option,) = decision.clarification["options"]
    assert option["specialist_id"] == "cops-compliance-auditor"
    assert "policy excerpt" in option["suggested_input"]


@pytest.mark.parametrize(
    "question",
    [
        "Do not start incident recovery yet; review our incident recovery plan first.",
        "Don't begin incident recovery, but please check the recovery plan.",
        "Hold off on incident recovery. Could you review our incident recovery document?",
    ],
)
def test_recovery_constraint_preserves_review(question: str) -> None:
    """Deferring execution can accompany an explicit request for advisory review."""
    decision = route_request(question)
    assert decision.primary_profile and decision.primary_profile.id == "cops-incident-responder"


def _paused_decision(question: str) -> RoutingDecision:
    """Verify that a withdrawal prevents delegation even if a new review follows."""
    from cops.routing.classifier import ClassifierRequest, ClassifierResponse

    calls = []

    def classify(request: ClassifierRequest) -> ClassifierResponse:
        """Record accidental submission of a query containing a withdrawn task."""
        calls.append(request)
        return ClassifierResponse("cops-soc-analyst", 0.99)

    decision = route_request(
        question,
        optional_classifier=classify,
        classifier_model="test-model",
        classifier_deadline_ms=500,
        classifier_token_budget=20,
    )
    assert not calls
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None and decision.triad_plan is None
    return decision


@pytest.mark.parametrize(
    "question",
    [
        "Do not review my login alert.",
        "Please cancel the review of this security incident report.",
        "Please check my sign-in logs. Never mind.",
        "Do not start incident recovery or review the plan.",
        "Cancel incident recovery. Do not review our incident recovery plan.",
    ],
)
def test_withdrawal_bypasses_optional_classifier(question: str) -> None:
    """A paused request must never reach an optional provider."""
    decision = _paused_decision(question)
    assert decision.clarification and not decision.clarification["options"]


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Review my sign-in alert; do not review the policy document.", "cops-soc-analyst"),
        ("Don't check the control matrix. Please check my login alert.", "cops-soc-analyst"),
        ("Review my sign-in logs but do not review the incident timeline.", "cops-soc-analyst"),
        ("Review the policy document and do not review the sign-in alert.", "cops-compliance-auditor"),
        ("Do not review my login alert, but review the incident timeline.", "cops-incident-responder"),
        ("Do not review my login alert, and can you check the incident timeline?", "cops-incident-responder"),
        ("Skip the incident timeline, could you please assess my login alert?", "cops-soc-analyst"),
        ("Skip my login alert then would you evaluate the incident timeline?", "cops-incident-responder"),
        ("Skip my login alert and analyse my new sign-in logs.", "cops-soc-analyst"),
        ("Skip my login alert and please can you analyze the incident timeline?", "cops-incident-responder"),
        ("Skip my login alert and the incident timeline.", None),
        ("Skip my login alert, and can you check the incident timeline? Never mind.", None),
        ("Review this security incident report. Skip the policy document.", "cops-incident-responder"),
        ("Do not review the old sign-in alert. Please review the new login alert.", "cops-soc-analyst"),
        ("Skip the login export, but could you check my new sign-in records?", "cops-soc-analyst"),
        ("Cancel the review of the security incident report. Review our incident timeline.", "cops-incident-responder"),
        ("Do not review the old sign-in alert. The new login alert is archived.", None),
        ("Cancel the review. Please check the incident timeline.", "cops-incident-responder"),
        ("Review my login alert. Never mind. Check the incident timeline.", "cops-incident-responder"),
        ("Review the policy document and the incident timeline. Cancel. Review my login alert.", "cops-soc-analyst"),
        ("Cancel the review, then please check my sign-in records.", "cops-soc-analyst"),
        ("The request was withdrawn. Can you assess this incident timeline?", "cops-incident-responder"),
        ("Review my sign-in alert. Cancel the review. Please check the control matrix.", "cops-compliance-auditor"),
        ("Review my sign-in records. Never mind. Please check the new sign-in alert.", "cops-soc-analyst"),
        ("Review my login alert. Cancel the review. The incident timeline is attached.", None),
        ("Cancel the review. Please check my sign-in logs. Never mind.", None),
        ("Cancel the review. If the owner agrees, check the incident timeline.", None),
        ("Cancel the review. Please check the incident timeline if the owner agrees.", None),
        ("Cancel the review, and if authorized, check the login alert.", None),
        ("Check the login alert. If it is routine, stop the review. Never mind.", None),
        ("Check the login alert. If it is routine, stop the review. Stop the investigation.", None),
        ("Cancel the review. If authorized, check the timeline. Check my login alert.", "cops-soc-analyst"),
        (
            "Cancel the review. Please check the incident timeline to determine if containment worked.",
            "cops-incident-responder",
        ),
        (
            "Cancel the review. Please check the incident timeline to determine whether containment worked.",
            "cops-incident-responder",
        ),
        ("Cancel the review. Check my login alert to find out when the session ended.", "cops-soc-analyst"),
        ("Cancel the review. Can you check if the login alert is a duplicate?", "cops-soc-analyst"),
        ("Cancel the review. Review my login alert and tell me if it is a duplicate.", "cops-soc-analyst"),
        ("Cancel the review. Assess when containment began using the incident timeline.", "cops-incident-responder"),
        ("Cancel the review. If the owner agrees, check if the login alert is a duplicate.", None),
        ("Cancel the review. Check if the login alert is a duplicate only if authorized.", None),
        ("Cancel the review. Review my login alert to see if it is routine when the owner agrees.", None),
        ("Cancel the review. Review the incident timeline only when authorized.", None),
        (
            "Cancel the review. Check the incident timeline to decide if we should stop the review.",
            "cops-incident-responder",
        ),
        (
            "Cancel the review. Please check the incident timeline to determine if containment worked. Stop the review.",
            None,
        ),
        ("Cancel the review. Check the incident timeline if authorized and tell me if containment worked.", None),
        (
            "Cancel the review. Check the incident timeline to see if containment worked, then check my login alert. Skip the login alert.",
            "cops-incident-responder",
        ),
        ("Cancel the review. Do not review the incident timeline.", None),
        (
            "Never mind. Review my login alert. Stop the investigation. Check my incident timeline.",
            "cops-incident-responder",
        ),
        ("Review my login alert. Cancel the review of my login alert.", None),
        ("Do not cancel the review of my sign-in alert. Never mind.", None),
        ("Do not review the old sign-in alert. Review the new login alert. Cancel.", None),
        ("Do not review the policy document or my sign-in logs.", None),
        ("Review the policy document and the sign-in alert. Never mind.", None),
    ],
)
def test_targeted_withdrawal(question: str, expected: str | None) -> None:
    """Pause inference and retain only evidence choices belonging to active reviews."""
    decision = _paused_decision(question)
    assert decision.clarification
    options = [item["specialist_id"] for item in decision.clarification["options"]]
    assert options == ([expected] if expected else [])
    reason = decision.clarification["reason"]
    assert reason == (
        "A review was withdrawn. Confirm which evidence to use before continuing."
        if expected
        else "The evidence review was withdrawn."
    )


@pytest.mark.parametrize(
    "question",
    [
        "I have the incident recovery document. Do you need any context? Please review the recovery steps.",
        "Here is our incident recovery plan. Which section is useful? Could you check the recovery plan?",
    ],
)
def test_review_after_context_question(question: str) -> None:
    """An affirmative review clause after a context question supplies the missing objective."""
    decision = route_request(question)
    assert decision.primary_profile and decision.primary_profile.id == "cops-incident-responder"


@pytest.mark.parametrize(
    "question", ["Was this sign-in unusual?", "Were those logins suspicious?", "Summarize the sign-in evidence."]
)
def test_retrospective_soc_question(question):
    decision = route_request(question)
    assert decision.status == "routed"
    assert decision.primary_profile.id == "cops-soc-analyst"


@pytest.mark.parametrize(
    "question",
    [
        "Was this sign-in unusual or should we change the policy?",
        "Do not summarize the sign-in evidence.",
        "Were those logins in the file?",
    ],
)
def test_retrospective_soc_boundary(question):
    assert route_request(question).status == "clarification_required"


@pytest.mark.parametrize(
    "question",
    [
        "Does this sign-in look out of character?",
        "Was that login normal for this user?",
        "Was this sign-in out of character?",
        "Were those logins typical for that account?",
        "Did this login look normal for the user?",
        "Was this login different from the usual pattern?",
        "What did these sign-ins have in common?",
    ],
)
def test_login_comparison(question):
    decision = route_request(question)
    assert decision.status == "routed"
    assert decision.primary_profile.id == "cops-soc-analyst"


@pytest.mark.parametrize(
    "question",
    [
        "Check whether our Sentinel and Splunk detections catch the bundled cases.",
        "Did our detections catch the bundled cases?",
        "Which alert rules missed expected matches?",
        "Did our rules miss any test cases?",
        "How many false alarms did our rules produce?",
        "Which detections missed expected matches?",
    ],
)
def test_rule_results(question):
    decision = route_request(question)
    assert decision.status == "routed"
    assert decision.primary_profile.id == "cops-detection-engineer"


@pytest.mark.parametrize(
    "question",
    [
        "Did our rules miss any court cases?",
        "Did our rules miss any cases or should we rewrite them?",
        "Was this sign-in out of character or was it a policy exception?",
        "Did the detections miss any test cases? Hold the review.",
        "Do not check whether our rules miss any test cases.",
        "Was this login normal for the training exercise?",
        'She asked "Did our rules miss any test cases?"',
    ],
)
def test_comparison_needs_clear_goal(question):
    assert route_request(question).status == "clarification_required"
