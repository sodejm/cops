"""Exercise evidence hints through routing and its public entry points."""

import json

import pytest

from cops.catalog import ROOT
from cops.cli import main
from cops.routing import ClassifierResponse, route_request
from cops.routing.catalog import get_specialist
from cops.routing.cli import main as routing_main
from cops.routing.detection_quality import QUESTION, SCOPE_OPTIONS


@pytest.mark.parametrize(
    ("query", "kind", "specialist"),
    [
        ("Can you take a look?", "source-diff", "cops-appsec-engineer"),
        ("Can you take a look?", "alert", "cops-soc-analyst"),
        ("Can you look at this PR diff?", None, "cops-appsec-engineer"),
        ("Can you look at this sign-in alert?", None, "cops-soc-analyst"),
        ("Can you look at this incident timeline?", None, "cops-incident-responder"),
        ("Can you look at this detection rule?", None, "cops-detection-engineer"),
        ("Can you look at this KQL query?", None, "cops-sentinel-kql-engineer"),
        ("I have a Sentinel KQL query", None, "cops-sentinel-kql-engineer"),
        ("Can you look at this policy document?", None, "cops-compliance-auditor"),
    ],
)
def test_vague_ask_gets_evidence_specific_guidance(query, kind, specialist):
    decision = route_request(query, input_kinds=(kind,) if kind else ())
    assert decision.primary_profile is None
    assert decision.status == "clarification_required"
    (option,) = decision.clarification["options"]
    assert option["specialist_id"] == specialist
    assert option["suggested_input"]
    assert option["tools"]


def test_file_format_alone_does_not_suggest_specialist_tools():
    decision = route_request("Can you look at this CSV?")
    assert decision.status == "clarification_required"
    assert not decision.clarification["options"]
    assert "source-diff" in decision.clarification["supported_input_kinds"]


def test_classifier_is_not_called_when_evidence_leaves_a_choice():
    calls = []

    def classifier(request):
        calls.append(request)
        return ClassifierResponse("cops-appsec-engineer", 1.0, tokens_used=1)

    decision = route_request(
        "Can you take a look?",
        input_kinds=("source-diff", "alert"),
        optional_classifier=classifier,
        classifier_model="test-model",
        classifier_deadline_ms=100,
        classifier_token_budget=50,
    )
    assert not calls
    assert decision.primary_profile is None
    assert {option["specialist_id"] for option in decision.clarification["options"]} == {
        "cops-appsec-engineer",
        "cops-soc-analyst",
    }


@pytest.mark.parametrize(
    "query",
    ["cops-sentinel-kql-engineer", "Review this Microsoft Sentinel KQL query for high ingestion cost"],
)
def test_goal_and_matching_evidence_allow_routing(query):
    decision = route_request(query, input_kinds=("sentinel-query", "sentinel-query"))
    assert decision.status == "routed"
    assert decision.primary_profile.id == "cops-sentinel-kql-engineer"


def test_exact_profile_id_preserves_intentional_selection():
    decision = route_request("cops-sentinel-kql-engineer", input_kinds=("source-diff",))
    assert decision.status == "routed"
    assert decision.primary_profile.id == "cops-sentinel-kql-engineer"


ENTRY_POINTS = [(main, "route"), (main, "explain"), (routing_main, "route")]
APPSEC = "cops-appsec-engineer"


@pytest.mark.parametrize(("entry", "command"), ENTRY_POINTS)
def test_bundled_clarification_matches_public_workflow(entry, command, capsys):
    args = [command, "Check these detections"]
    assert entry([*args, "--json"]) == 0
    json_output = json.loads(capsys.readouterr().out)
    decision = json_output["routing"] if command == "explain" else json_output
    assert decision["status"] == "clarification_required"
    assert decision["clarification"]["question"] == QUESTION
    assert decision["clarification"]["scope_options"] == list(SCOPE_OPTIONS)
    assert entry(args) == 0
    output = capsys.readouterr().out
    assert output.count("?") == 1
    assert QUESTION in output
    assert all(choice in output for choice in SCOPE_OPTIONS)
    assert "First step — Reply with your choice to the review request." in output


def test_routing_skill_uses_shared_journey_fields():
    relative = "skills/route-security-specialist/SKILL.md"
    canonical = (ROOT / ".agents" / relative).read_text()
    assert (ROOT / ".claude" / relative).read_text() == canonical
    for field in (
        "next_steps.interpretation",
        "next_steps.first_step",
        "next_steps.you_provide",
        "clarification.question",
        "label",
        "one_line_purpose",
        "--select <specialist-id>",
    ):
        assert f"`{field}`" in canonical
    assert get_specialist(APPSEC).first_step not in canonical


@pytest.mark.parametrize(("entry", "command"), ENTRY_POINTS)
def test_cli_evidence_guidance(entry, command, capsys):
    profile = get_specialist(APPSEC).to_dict()
    args = [command, "Can you take a look?", "--input-kind", "source-diff"]
    assert entry([*args, "--json"]) == 0
    json_output = json.loads(capsys.readouterr().out)
    decision = json_output["routing"] if command == "explain" else json_output
    assert decision["version"] == "cops.routing-decision/v2"
    assert decision["status"] == "clarification_required"
    clarification = decision["clarification"]
    (option,) = clarification["options"]
    assert clarification["question"] == profile["clarifying_question"]
    assert option == {
        "specialist_id": APPSEC,
        "display_name": profile["display_name"],
        "label": profile["display_name"],
        "one_line_purpose": profile["one_line_purpose"],
        "you_provide": profile["you_provide"],
        "approval_in_words": f"Use {profile['display_name']}",
        "suggested_input": "A redacted code diff and a description of the behavior that changed.",
        "tools": profile["tools"],
        "purpose": profile["purpose"],
        "required_permissions": profile["required_permissions"],
        "interactive_authorization_required": False,
    }
    assert entry(args) == 0
    assert capsys.readouterr().out.splitlines() == [
        "Interpretation — The request needs one material detail before a specialist can be selected.",
        profile["clarifying_question"],
        f"  {profile['display_name']} — {profile['one_line_purpose']}",
        f"    Reply — Use {profile['display_name']}",
        "First step — Choose one offered option or answer in your own words.",
    ]
    assert entry([*args, "--details"]) == 0
    details = capsys.readouterr().out
    assert "Suggested input" in details
    assert "python3 -m cops assess application_security" in details
    assert APPSEC in details


@pytest.mark.parametrize(("entry", "command"), ENTRY_POINTS)
def test_clear_journey_uses_registry_guidance(entry, command, capsys, monkeypatch):
    def unavailable(*_args, **_kwargs):
        pytest.fail("A clear default route must not request model advice")

    monkeypatch.setattr("cops.routing.cli.advise_models", unavailable)
    profile = get_specialist(APPSEC).to_dict()
    args = [command, "Please check whether this patch introduces a security bug.", "--input-kind", "source-diff"]
    assert entry([*args, "--json"]) == 0
    json_output = json.loads(capsys.readouterr().out)
    decision = json_output["routing"] if command == "explain" else json_output
    interpretation = f"{profile['display_name']} is the suggested specialist for this request."
    assert decision["status"] == "routed"
    assert decision["primary_profile"] == profile
    assert decision["clarification"] is None
    assert decision["next_steps"] == {
        "interpretation": interpretation,
        "first_step": profile["first_step"],
        "you_provide": profile["you_provide"],
    }
    assert entry(args) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"Interpretation — {interpretation}",
        f"{profile['display_name']} — {profile['one_line_purpose']}",
        f"First step — {profile['first_step']}",
    ]


@pytest.mark.parametrize(("entry", "command"), ENTRY_POINTS)
def test_explicit_selection_preserves_query_without_scoring(entry, command, capsys, monkeypatch):
    def unexpected(*_args, **_kwargs):
        pytest.fail("An explicit specialist selection must bypass scoring and model advice")

    monkeypatch.setattr("cops.routing.classifier._candidate_scores", unexpected)
    monkeypatch.setattr("cops.routing.cli.route_request", unexpected)
    monkeypatch.setattr("cops.routing.cli.advise_models", unexpected)
    original = "  Can you take a look?  "
    flags = ["--critical"] if command == "route" else []
    assert entry([command, original, "--select", APPSEC, *flags, "--json"]) == 0
    json_output = json.loads(capsys.readouterr().out)
    decision = json_output["routing"] if command == "explain" else json_output
    assert decision["query"] == original
    assert decision["primary_profile"]["id"] == APPSEC
    assert not decision["ranked_candidates"]
    assert decision["clarification"] is None
    if flags:
        for role in ("primary", "skeptic", "auditor"):
            member = decision["triad_plan"][role]
            profile = get_specialist(member["specialist_id"]).to_dict()
            for field in ("one_line_purpose", "you_provide", "first_step"):
                assert member[field] == profile[field]
    assert entry([command, original, "--select", "unregistered-specialist", "--json"]) == 2
    assert json.loads(capsys.readouterr().err) == {"error": "invalid_specialist_selection"}


@pytest.mark.parametrize("entry", [main, routing_main])
def test_bundled_review_respects_declared_evidence(entry, capsys):
    query = "Check the bundled Sentinel and Splunk rules against their labeled fixtures."
    assert entry(["route", query, "--input-kind", "detection-rule", "--json"]) == 0
    decision = json.loads(capsys.readouterr().out)
    assert decision["primary_profile"]["id"] == "cops-detection-engineer"
    assert decision["recommended_skills"] == ["detection-quality-review"]

    assert entry(["route", query, "--input-kind", "source-diff", "--json"]) == 0
    decision = json.loads(capsys.readouterr().out)
    assert decision["status"] == "clarification_required"
    assert decision["primary_profile"] is None
    assert {option["specialist_id"] for option in decision["clarification"]["options"]} == {
        "cops-detection-engineer",
        "cops-appsec-engineer",
    }

    assert entry(["route", query, "--input-kind", "detection-rule", "--input-kind", "alert", "--json"]) == 0
    decision = json.loads(capsys.readouterr().out)
    assert decision["status"] == "clarification_required"
    assert decision["primary_profile"] is None
