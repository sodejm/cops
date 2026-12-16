"""Defensive everyday requests exercise public routing, including conservative near misses."""

import json
import re
from pathlib import Path

import pytest

from cops.routing import load_specialists_registry, route_request
from cops.routing.cli import render_decision

_CLEAR = [
    ("Ransomware is spreading on our file server", "incident-responder"),
    ("Someone logged in from a country we do not operate in", "soc-analyst"),
    ("I think we got phished, what do I do?", "incident-responder"),
    ("Write a Sentinel detection for password spraying", "sentinel-kql-engineer"),
    ("Which of our Entra apps have too many permissions?", "identity-specialist"),
    ("Could you please review my Entra application permissions?", "identity-specialist"),
    ("Why did my sign-in alert fire?", "soc-analyst"),
    ("Please help me draft an incident response plan.", "incident-responder"),
    ("Please check our Sentinel rule for syntax errors", "sentinel-kql-engineer"),
    ("How long should we keep our audit logs?", "logging-architect"),
    ("What events should I log in my application?", "logging-architect"),
    ("Help us prepare for our SOC 2 audit.", "compliance-auditor"),
    ("Can you find missing audit evidence?", "compliance-auditor"),
    ("Would you compare our detection rules?", "detection-engineer"),
    ("Check whether this rule catches the sample events", "detection-engineer"),
]


@pytest.mark.parametrize(("question", "owner"), _CLEAR)
def test_standalone_request_selects_owner(question: str, owner: str) -> None:
    """A whole request must select its owner, including any critical review plan."""
    decision = route_request(question)
    assert decision.status == "routed"
    assert decision.primary_profile and decision.primary_profile.id == "cops-" + owner
    assert any("request" in reason.lower() for reason in decision.match_reasons)
    assert not decision.interactive_authorization_required
    if owner in {"incident-responder", "identity-specialist"}:
        assert decision.criticality == "critical"
        assert decision.triad_plan is not None


@pytest.mark.parametrize(
    "question",
    [
        "Do not find missing audit evidence.",
        "Please don't draft an incident response plan.",
        "Could you stop preparing for our SOC 2 audit?",
        "Why did my sign-in alert fire? Never mind.",
        "We no longer need to compare detection rules.",
        "What events should we record?",
        "Why did this notification fire?",
        "In the supplied sign-in records, do not check the unusual login.",
        "In the provided CSV, please review the event.",
        "I have a weather notification. Was it really me?",
        "I have a list of non-sign-ins. Was it really me?",
        "If ransomware is spreading on our file server, what does that sentence mean?",
        "Someone did not log in from abroad.",
        'Translate "Review our Entra app permissions" into French.',
        "‘Which Entra apps have too many permissions?’",
        "What if someone asked you to review Entra app permissions?",
        "Which Entra apps have too many permissions, or should we compare detection rules?",
        "Compare our detection rules and draft an incident response plan.",
        "The slide says: find missing audit evidence.",
        "We already decided how long we should keep our audit logs.",
        "What events should I log in my application form for the race?",
        "Someone found a book called 'Ransomware is spreading on our file server'.",
        "We got phished in a board game.",
        "Review Entra app permissions.txt",
        "Sentinel",
        "Help me start a security project",
    ],
)
def test_quoted_incomplete_and_competing_goals_need_clarification(question: str) -> None:
    """A sentence inside another request is insufficient for a specialist assignment."""
    decision = route_request(question)
    assert decision.status == "clarification_required"
    assert not decision.primary_profile
    assert decision.clarification and len(decision.clarification["options"]) <= 3


def test_defensive_profiles_have_distinct_everyday_triggers() -> None:
    """Keep all seven profile vocabularies auditable in the public registry."""
    profiles = {profile.id: profile for profile in load_specialists_registry()}
    for owner in {owner for _, owner in _CLEAR}:
        triggers = profiles["cops-" + owner].symptom_triggers
        assert len(set(triggers)) >= 15


_CONTEXT = [
    ("Please look into this unexpected login on my work account with the attached CSV.", "soc-analyst"),
    ("I need to review the suspicious sign-in using only our redacted login history.", "soc-analyst"),
    ("Can you assess this account warning using a local export?", "soc-analyst"),
    ("Was there a successful login after several failed attempts?", "soc-analyst"),
    ("Would you check this sign in history for odd activity?", "soc-analyst"),
    ("Explain why this login alert fired.", "soc-analyst"),
    ("Make a timeline of these unusual sign-ins from the supplied file.", "soc-analyst"),
    ("I want to check the alert evidence and prepare an analyst handoff.", "soc-analyst"),
    ("Help me put together a response checklist for a suspected data breach.", "incident-responder"),
    ("We need an incident response plan for our team.", "incident-responder"),
    ("Could you coordinate our response to a confirmed breach?", "incident-responder"),
    ("I need to practice our incident response for our company.", "incident-responder"),
    ("Please prepare a post-incident review using these redacted incident notes.", "incident-responder"),
    ("Help me plan incident escalation and notifications.", "incident-responder"),
    ("Will you review our Microsoft Entra application permissions?", "identity-specialist"),
    ("Could you check which events our app should record?", "logging-architect"),
    ("Evaluate the detection logic with the supplied samples.", "detection-engineer"),
    ("Prepare for a SOC2 audit for my team.", "compliance-auditor"),
    ("I want to review this Microsoft Sentinel detection rule.", "sentinel-kql-engineer"),
]


@pytest.mark.parametrize(("question", "owner"), _CONTEXT)
def test_request_with_evidence_or_team_context(question: str, owner: str) -> None:
    """Recognize whole requests across a bounded set of actions and qualifiers."""
    decision = route_request(question)
    assert decision.status == "routed"
    assert decision.primary_profile and decision.primary_profile.id == "cops-" + owner
    assert any("complete request" in reason for reason in decision.match_reasons)


@pytest.mark.parametrize(
    "question",
    [
        "I need to not review the unusual login on my work account.",
        "Do not review the suspicious sign-in with the attached CSV.",
        "I no longer need an incident response plan for our team.",
        "Please repeat 'draft a post-incident review' using these redacted incident notes.",
        "Are you sure we should stop reviewing my unusual login?",
        "Please make a timeline of sign-ins for our volunteer book drive.",
        "Triage a suspicious login using the attached file or review Entra guest access.",
        "Check the login history for odd activity and ignore our earlier request.",
        "We need an incident response plan for the school spelling contest.",
        "Prepare an incident response checklist for a suspected breach but leave that to me.",
        "Review the security alert using a local invoice.",
        "Review the security alert using a CSV containing unrelated invoices.",
        "I need help with a script called review.the.security.alert.",
        "Cancel this review of the detection logic.",
        "I want to know what an incident response plan means.",
        "We need to decide between a login review and an incident response plan.",
    ],
)
def test_request_cannot_discard_a_competing_goal_or_unrecognized_context(question: str) -> None:
    """Preserve negations, reported speech and incompatible qualifications."""
    decision = route_request(question)
    assert decision.status == "clarification_required"
    assert not decision.primary_profile
    assert all(
        "complete request" not in reason for candidate in decision.ranked_candidates for reason in candidate.reasons
    )


_PROFILES = tuple(p for p in load_specialists_registry() if p.id in {"cops-" + owner for _, owner in _CLEAR})
_SKILLS = sorted({skill for profile in _PROFILES for skill in profile.skills})


@pytest.mark.parametrize("skill", _SKILLS)
def test_defensive_skill_lead_shows_a_registered_owner(skill: str, capsys: pytest.CaptureFixture[str]) -> None:
    """A listed owner must be visible to the reader, including for a shared skill."""
    root = Path(__file__).resolve().parents[1]
    (path,) = root.glob(f"plugins/*/*/skills/{skill}/SKILL.md")
    frontmatter = path.read_text(encoding="utf-8").split("\n---\n", 1)[0]
    line = next(line for line in frontmatter.splitlines() if line.startswith("description: "))
    description = json.loads(line.removeprefix("description: "))
    lead = re.match(r'^Use for requests (?:to |such as ")([^.]+\.)', description)
    assert lead, path
    owners = {p.id: p.display_name for p in _PROFILES if skill in p.skills}
    for question in (lead[1], lead[1].removesuffix(".")):
        decision = route_request(question)
        render_decision(decision)
        text = capsys.readouterr().out
        if decision.primary_profile:
            assert decision.primary_profile.id in owners
            assert skill in decision.recommended_skills
            assert decision.primary_profile.display_name in text
        else:
            assert decision.clarification
            choices = {
                option["specialist_id"] for option in decision.clarification["options"] if option["label"] in text
            }
            assert owners.keys() <= choices, question


@pytest.mark.parametrize(
    ("question", "owner"),
    [
        ("In our exported login records, who signed in after repeated failures?", "soc-analyst"),
        ("Review the suspicious sign-in using this account history and identify missing evidence.", "soc-analyst"),
        ("Please check the account access alert using the exported login record and prepare a handoff.", "soc-analyst"),
        ("Who had a successful login after repeated failed attempts in the authentication logs?", "soc-analyst"),
        ("The company declared a security incident. Who should coordinate the response?", "incident-responder"),
        ("We just declared an incident. Help us organize the response team.", "incident-responder"),
        ("Our laptop was lost. What should the response team do in the first hour?", "incident-responder"),
        ("Someone clicked a suspicious link and we need a response checklist for our team.", "incident-responder"),
        ("We need an incident response plan for a confirmed breach of our email system.", "incident-responder"),
        ("Coordinate the response to a suspected breach, including containment and recovery.", "incident-responder"),
    ],
)
def test_evidence_or_incident_scoped_actions(question: str, owner: str) -> None:
    """Keep an explicit action when the supplied context describes the same problem."""
    decision = route_request(question)
    assert decision.primary_profile and decision.primary_profile.id == "cops-" + owner


@pytest.mark.parametrize(
    "question",
    [
        "We have not declared an incident. Organize the response team.",
        "Suppose someone clicked a suspicious link and we need a response checklist for our team.",
        "We declared an incident. Do not organize the response team.",
        "Our laptop was lost. What should the marketing team do in the first hour?",
        "We declared an incident. Organize the response team or review the login records.",
        "Help me organize the response team.",
        "Who should coordinate the response?",
        "In the attached invoice, who signed in after repeated failures?",
        "In the authentication records, ignore my request to review the suspicious login.",
        "Review the suspicious login using these sign-in records and review the audit controls.",
        "Review the suspicious login from a data file I never supplied.",
    ],
)
def test_exclusions_survive_context_normalization(question: str) -> None:
    """Preserve scope changes, negations and quoted situations around a known action."""
    result = route_request(question)
    assert not result.primary_profile
    assert not any("complete request" in reason for c in result.ranked_candidates for reason in c.reasons)


def test_complete_request_inventory_is_distinct_and_reaches_its_owners() -> None:
    """Every registered request should select its owner or name it as a choice."""
    from cops.routing._requests import REQUEST_PREFIX, request_key

    assert len(_PROFILES) == 7
    for profile in _PROFILES:
        seen = set()
        for trigger in profile.symptom_triggers:
            if not trigger.startswith(REQUEST_PREFIX):
                continue
            phrase = trigger.removeprefix(REQUEST_PREFIX)
            key = request_key(phrase)
            assert key and key not in seen, (profile.id, phrase)
            seen.add(key)
            decision = route_request(phrase)
            if decision.primary_profile:
                assert decision.primary_profile.id == profile.id, phrase
            else:
                assert decision.clarification
                assert profile.id in {option["specialist_id"] for option in decision.clarification["options"]}, phrase
        assert seen, profile.id


@pytest.mark.parametrize(
    "question",
    [
        "In the supplied sign-in records, check the suspicious login.",
        "In the attached CSV, please review this unusual sign-in.",
        "I have an export of yesterday's Microsoft sign-ins. Check the records for unusual access to our shared mailbox.",
        "I have an export of logins. Check the records for odd access to our shared mailbox.",
        "Why did this alert fire on my work account?",
        "I have the Entra login history. Please check the records for unusual access to our shared mailbox.",
        "I received an alert about an odd sign-in location. Was it really me?",
        "Is this alert a false positive? Here is the redacted identity alert.",
        "Here are my login records. Check whether anyone logged in after repeated failures.",
        "In the authentication records, did anyone get into my account after repeated failures?",
        "Review the identity provider sign-in history for odd locations.",
        "Create a timeline for this user's suspicious sign-ins.",
        "Please check my login evidence I supplied for unusual activity.",
        "I have the sign-in records. Does the evidence support the alert?",
        "Our account logged in from abroad. Please review that activity.",
    ],
)
def test_login_context_supports_related_questions(question: str) -> None:
    """A bounded record description can supply the subject of a related question."""
    decision = route_request(question)
    assert decision.primary_profile and decision.primary_profile.id == "cops-soc-analyst"


@pytest.mark.parametrize(
    "question",
    [
        "Why did this alert fire?",
        "Why did my notification fire?",
        "Was it really me?",
        "Is this alert a false positive?",
        "Review that activity.",
        "Does the evidence support the alert?",
        "I received a news alert. Was it really me?",
        "I have my address book. Review the records for suspicious access to the shared mailbox.",
        "I don't have the login records. Does the evidence support the alert?",
        "I have the login records. Don't check whether anyone logged in after repeated failures.",
        "I have a login history. Review that activity and change my email address.",
        "I have the login records. Is the phone battery notification a false positive?",
        "Is this alert a false positive? Here is a redacted parking alert.",
        "The account logged in from abroad. Could you review the quarterly income?",
        "We declared an incident. Does the evidence support the alert?",
        "I have the login records. Who should coordinate the response?",
    ],
)
def test_a_generic_or_mismatched_subject_does_not_supply_a_goal(question: str) -> None:
    """Preserve the subject of the question, including across sentence boundaries."""
    decision = route_request(question)
    assert not decision.primary_profile
    assert not any("Matched complete request" in reason for c in decision.ranked_candidates for reason in c.reasons)


@pytest.mark.parametrize(
    "question",
    [
        "Please do not review our Microsoft Sentinel rule.",
        "Do not review our Entra permissions.",
        "Could you please not review our Entra permissions?",
        "Please don't draft a security logging design.",
        "Don’t prepare evidence for a compliance audit.",
        "Do not prepare evidence for a compliance audit.",
        "Do not draft a security logging design.",
        "Do not review the detection rule for telemetry coverage.",
        "Do not plan incident recovery.",
        "Do not perform alert triage.",
        "Do not review the unusual login.",
        "Do not review the unusual login using the attached CSV.",
        "Do not review our Microsoft Sentinel rule. Review my Entra permissions.",
        'Translate "Review our Microsoft Sentinel rule" into French.',
        'Please translate "Review our Sentinel rule" into French.',
        "Can you translate ‘Review our Microsoft Sentinel rule’ into German?",
        'Rewrite "Review our Entra permissions" for a new reader.',
        "Review the Microsoft Sentinel rule or review Entra role assignments.",
        "Review this Sentinel rule or review Entra role assignments.",
        "Compare detection rules or plan the incident response.",
    ],
)
def test_withheld_or_competing_goals_pause_inference(question: str) -> None:
    """A high-scoring phrase must not override the actual goal or reach a provider."""
    from cops.routing.classifier import ClassifierRequest, ClassifierResponse

    calls = []

    def classify(request: ClassifierRequest) -> ClassifierResponse:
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
    assert decision.primary_profile is None


@pytest.mark.parametrize(
    "question",
    [
        "Do not skip the review of our Microsoft Sentinel rule.",
        "Do not include names when you review the Microsoft Sentinel rule.",
        "Review our Microsoft Sentinel rule. Do not include names.",
        "Please check our Sentinel rule for syntax errors.",
        "Review our Microsoft Sentinel rule for syntax or formatting.",
    ],
)
def test_constraints_preserve_an_affirmative_goal(question: str) -> None:
    """A privacy instruction or an alternative noun is not a competing review."""
    result = route_request(question)
    assert result.primary_profile and result.primary_profile.id == "cops-sentinel-kql-engineer"


@pytest.mark.parametrize(
    "prefix", ["Translate:", "Translate this:", "Rewrite this sentence:", "Please paraphrase the text:"]
)
def test_quoted_task_does_not_supply_choices(prefix: str) -> None:
    """The text under discussion supplies neither a task nor a specialist."""
    result = route_request(f'{prefix} "Review our Microsoft Sentinel rule."')
    assert result.clarification
    assert result.clarification["question"] == "Is there another outcome you want help with?"
    assert not result.clarification["options"]
    assert not result.ranked_candidates


def test_choices_reflect_both_goals_or_neither() -> None:
    """Never steer the user to one alternative through a merged topic score."""
    result = route_request("Review the Microsoft Sentinel rule or review Entra role assignments.")
    assert result.clarification
    assert result.clarification["question"] == "Which task should the review prioritize?"
    assert [item["specialist_id"] for item in result.clarification["options"]] == [
        "cops-sentinel-kql-engineer",
        "cops-identity-specialist",
    ]
    assert [c.reasons for c in result.ranked_candidates] == [
        ("Matched task 1 of 2 possible tasks.",),
        ("Matched task 2 of 2 possible tasks.",),
    ]
    ambiguous = route_request("Review the Microsoft Sentinel rule or draft a document.")
    assert ambiguous.clarification and not ambiguous.clarification["options"]


def test_declined_task_preserves_only_declared_evidence_and_explicit_selection() -> None:
    """A declared input can still be reviewed without assuming the declined goal."""
    query = "Do not review our Microsoft Sentinel rule."
    paused = route_request(query, input_kinds=("policy-document",))
    assert paused.clarification and paused.primary_profile is None
    options = paused.clarification["options"]
    assert options and all("suggested_input" in item for item in options)
    assert all(item["specialist_id"] != "cops-sentinel-kql-engineer" for item in options)
    explicit = route_request(f"{query} Use @identity-specialist.")
    assert explicit.primary_profile and explicit.primary_profile.id == "cops-identity-specialist"


@pytest.mark.parametrize(
    "suffix",
    [
        "or review our Sentinel rule.",
        "or review Entra role assignments or review our Microsoft Sentinel rule.",
        "or review Entra role assignments or check my unusual sign-in or prepare audit evidence.",
    ],
)
def test_options_do_not_conflate_tasks_or_hide_overflow(suffix: str) -> None:
    """When specialist choices cannot capture the alternatives, ask in words."""
    result = route_request(f"Review the Microsoft Sentinel rule {suffix}")
    assert result.clarification and not result.clarification["options"]
    assert result.clarification["question"] == "Which task should the review prioritize?"
    assert not result.ranked_candidates


def test_three_independent_owners_fit_the_shortlist() -> None:
    """Offer all three tasks at the limit in the user's order."""
    result = route_request(
        "Review the Microsoft Sentinel rule or review Entra role assignments or check my unusual sign-in."
    )
    assert result.clarification
    assert [option["specialist_id"] for option in result.clarification["options"]] == [
        "cops-sentinel-kql-engineer",
        "cops-identity-specialist",
        "cops-soc-analyst",
    ]


@pytest.mark.parametrize(
    "question",
    [
        "Check our Sentinel rule for syntax errors!",
        "Please, check our Sentinel rule for syntax errors.",
        "Could you please, check our Sentinel rule for syntax errors?",
    ],
)
def test_courtesy_punctuation_preserves_complete_requests(question: str) -> None:
    """A courtesy comma and final exclamation mark keep the same affirmative intent."""
    result = route_request(question)
    assert result.primary_profile and result.primary_profile.id == "cops-sentinel-kql-engineer"


@pytest.mark.parametrize(
    "question",
    [
        "Please, do not review our Microsoft Sentinel rule.",
        "Please, do not check our Sentinel rule for syntax errors!",
        'Kindly, translate: "Review the Microsoft Sentinel rule!"',
        "Please, check our Entra permissions or review our Microsoft Sentinel rule.",
    ],
)
def test_courtesy_punctuation_preserves_boundaries(question: str) -> None:
    """The same punctuation cannot override a refusal, editing task or choice."""
    result = route_request(question)
    assert result.clarification and result.primary_profile is None
    assert result.match_reasons[0] in {
        "The requested action was declined.",
        "The quoted text is being edited or translated.",
        "The request offers a choice between tasks.",
    }


def test_reason_omits_unrequested_follow_up() -> None:
    """A matched registry example may contain work the user never asked to do."""
    result = route_request("Review the alert evidence.")
    assert result.primary_profile and result.primary_profile.id == "cops-soc-analyst"
    assert any("complete request" in reason for reason in result.match_reasons)
    assert all("handoff" not in reason.lower() for reason in result.match_reasons)


def test_shared_planning_skill_lead_offers_both_reviewers(capsys: pytest.CaptureFixture[str]) -> None:
    """Offer both owners of the published planning request before selecting one."""
    skill = "plan-sentinel-hunt"
    path = Path(__file__).resolve().parents[1] / "plugins/detection-hunting/sentinel-hunt-workbench/skills" / skill
    frontmatter = (path / "SKILL.md").read_text(encoding="utf-8").split("\n---\n", 1)[0]
    line = next(line for line in frontmatter.splitlines() if line.startswith("description: "))
    description = json.loads(line.removeprefix("description: "))
    lead = re.match(r'^Use for requests such as "([^"]+)"', description)
    assert lead
    owners = {p.id: p.display_name for p in load_specialists_registry() if skill in p.skills}
    assert owners.keys() == {"cops-sentinel-kql-engineer", "cops-threat-hunter"}

    for question in (lead[1], lead[1].removesuffix(".")):
        result = route_request(question)
        assert result.status == "clarification_required" and result.primary_profile is None
        assert result.clarification and not result.interactive_authorization_required
        options = {option["specialist_id"] for option in result.clarification["options"]}
        assert options == owners.keys(), question
        follow_up = result.clarification["question"].lower()
        assert "outcome" in follow_up and "evidence" in follow_up
        assert "query" not in follow_up
        assert result.recommended_skills == ()
        render_decision(result)
        rendered = capsys.readouterr().out
        assert all(label in rendered for label in owners.values())


@pytest.mark.parametrize("question", ["Do not plan a threat hunt.", 'Translate: "Help me plan a threat hunt."'])
def test_shared_planning_ignores_declined_and_quoted_requests(question: str) -> None:
    result = route_request(question)
    assert result.status == "clarification_required" and result.primary_profile is None
    assert result.clarification and result.clarification["options"] == []
    assert result.recommended_skills == ()


@pytest.mark.parametrize(
    ("question", "owner"),
    [
        ("Write a Sentinel query from my hunt plan.", "cops-sentinel-kql-engineer"),
        ("Check this existing hunt log coverage plan for missing source owners.", "cops-threat-hunter"),
    ],
)
def test_specific_planning_task_still_names_its_reviewer(question: str, owner: str) -> None:
    result = route_request(question)
    assert result.status == "routed"
    assert result.primary_profile and result.primary_profile.id == owner
