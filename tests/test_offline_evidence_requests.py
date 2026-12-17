"""Whole-request recommendations for supplied offline evidence."""

import json
from pathlib import Path

import pytest

from cops.routing import load_specialists_registry, route_request
from cops.routing._requests import REQUEST_PREFIX, request_key
from cops.routing.cli import render_decision

_EXAMPLES = {
    "cops-threat-intel-analyst": (
        "Could you please review the supplied threat summary to see whether the cited reports support the attribution?",
        "threat-intelligence-enrichment",
    ),
    "cops-forensic-collector": (
        "Could you please make a timeline from the supplied test event logs?",
        "telemetry-proof-tracing",
    ),
    "cops-tls-crypto-specialist": (
        "Please, check which TLS certificates expire first in our supplied inventory!",
        "tls-crypto-workbench",
    ),
    "cops-supply-chain-specialist": (
        "Would you examine which source revision produced the artifact in our supplied build records?",
        "supply-chain-cicd-workbench",
    ),
    "cops-secrets-remediation-specialist": (
        "Could you write a remediation checklist from the redacted exposure summary?",
        "secrets-remediation-workbench",
    ),
    "cops-network-segmentation-specialist": (
        "Please prepare an allowed traffic table from the approved network policy summary.",
        "network-segmentation-workbench",
    ),
    "cops-cloud-posture-specialist": (
        "Would you make a cloud policy evidence checklist from the supplied policy summary?",
        "cloud-posture-workbench",
    ),
}
_TELEMETRY_LEAD = "Check whether our test event reaches the logs."
_TELEMETRY_OWNERS = {
    "cops-detection-engineer",
    "cops-forensic-collector",
    "cops-compliance-auditor",
}
_SKILL_LEADS = {
    "cops-threat-intel-analyst": "Find context for this suspicious indicator.",
    "cops-tls-crypto-specialist": "Check which TLS certificates expire first in the supplied inventory.",
    "cops-supply-chain-specialist": "Check which source revision produced the artifact in the supplied build records.",
    "cops-secrets-remediation-specialist": "Draft a remediation checklist from the redacted exposure summary.",
    "cops-network-segmentation-specialist": "Draft an allowed traffic table from the approved network policy summary.",
    "cops-cloud-posture-specialist": "Make a cloud policy evidence checklist from the supplied policy summary.",
}


def _skill_description(skill: str) -> str:
    root = Path(__file__).resolve().parents[1]
    (path,) = root.glob(f"plugins/*/*/skills/{skill}/SKILL.md")
    frontmatter = path.read_text(encoding="utf-8").split("\n---\n", 1)[0]
    line = next(line for line in frontmatter.splitlines() if line.startswith("description: "))
    return json.loads(line.removeprefix("description: "))


@pytest.mark.parametrize("owner", _EXAMPLES)
def test_offline_evidence_request_selects_advisory_owner(owner: str) -> None:
    """A normalized complete request should identify the matching local skill."""
    prompt, skill = _EXAMPLES[owner]
    decision = route_request(prompt)
    assert decision.status == "routed"
    assert decision.primary_profile and decision.primary_profile.id == owner
    assert skill in decision.recommended_skills
    assert not decision.interactive_authorization_required
    assert sum(reason.startswith("Matched complete request") for reason in decision.match_reasons) == 1


@pytest.mark.parametrize("owner", _SKILL_LEADS)
def test_offline_skill_lead_selects_its_registered_owner(owner: str) -> None:
    """The skill's opening sentence names a supplied-evidence goal from the registry."""
    lead = _SKILL_LEADS[owner]
    _, skill = _EXAMPLES[owner]
    assert _skill_description(skill).lower().startswith("use for requests to " + lead.lower())
    assert {profile.id for profile in load_specialists_registry() if skill in profile.skills} == {owner}
    decision = route_request(lead)
    assert decision.primary_profile and decision.primary_profile.id == owner
    assert skill in decision.recommended_skills
    assert sum(reason.startswith("Matched complete request") for reason in decision.match_reasons) == 1


def test_shared_telemetry_skill_lead_offers_all_three_owners(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """One shared skill's opening request should offer three advisory choices."""
    skill = "telemetry-proof-tracing"
    description = _skill_description(skill)
    assert description.lower().startswith("use for requests to " + _TELEMETRY_LEAD.lower())
    assert {profile.id for profile in load_specialists_registry() if skill in profile.skills} == _TELEMETRY_OWNERS

    for prompt in (_TELEMETRY_LEAD, _TELEMETRY_LEAD.removesuffix(".")):
        decision = route_request(prompt)
        assert decision.status == "clarification_required"
        assert not decision.primary_profile
        assert decision.clarification
        options = {option["specialist_id"]: option for option in decision.clarification["options"]}
        assert set(options) == _TELEMETRY_OWNERS
        assert all(not option["interactive_authorization_required"] for option in options.values())
        assert {candidate.profile.id for candidate in decision.ranked_candidates} == _TELEMETRY_OWNERS
        for candidate in decision.ranked_candidates:
            assert candidate.score >= 8.0
            assert sum(reason.startswith("Matched complete request") for reason in candidate.reasons) == 1
        render_decision(decision)
        rendered = capsys.readouterr().out
        assert all(option["label"] in rendered for option in options.values())


@pytest.mark.parametrize("owner", _EXAMPLES)
def test_offline_request_inventory_is_distinct_and_reaches_its_owner(owner: str) -> None:
    """Each scoped phrase earns one match and keeps the intended owner visible."""
    profiles = {profile.id: profile for profile in load_specialists_registry()}
    phrases = [
        trigger.removeprefix(REQUEST_PREFIX)
        for trigger in profiles[owner].symptom_triggers
        if trigger.startswith(REQUEST_PREFIX)
    ]
    keys = [request_key(phrase) for phrase in phrases]
    assert len(keys) >= 15
    assert all(keys)
    assert len(set(keys)) == len(keys)

    for phrase in phrases:
        decision = route_request(phrase)
        if request_key(phrase) == request_key(_TELEMETRY_LEAD):
            assert decision.clarification, phrase
            assert {option["specialist_id"] for option in decision.clarification["options"]} == _TELEMETRY_OWNERS
        else:
            assert decision.primary_profile and decision.primary_profile.id == owner, phrase
        candidate = next(candidate for candidate in decision.ranked_candidates if candidate.profile.id == owner)
        assert sum(reason.startswith("Matched complete request") for reason in candidate.reasons) == 1, phrase


@pytest.mark.parametrize(
    "prompt",
    [
        "Find context for this.",
        "The editor wrote 'find context for this suspicious indicator'.",
        "Do not find context for this suspicious indicator.",
        "Copy the bibliography of the supplied threat summary.",
        "Do not make a timeline from the supplied test event logs.",
        "Translate 'check which TLS certificates expire first in the supplied inventory' into Spanish.",
        "The request did not say which build records to review.",
        "What if someone asked us to draft a remediation checklist from the redacted exposure summary?",
        "The card says 'make a cloud policy evidence checklist from the supplied policy summary'.",
        "What needs to be done with these records?",
        "Review the attached schedule.",
    ],
)
def test_offline_near_miss_gets_no_complete_request_match(prompt: str) -> None:
    """Open choices, reported speech and declined reviews should ask before proceeding."""
    decision = route_request(prompt)
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None
    assert decision.clarification and len(decision.clarification["options"]) <= 3
    assert not decision.interactive_authorization_required
    assert all(
        not reason.startswith("Matched complete request")
        for candidate in decision.ranked_candidates
        for reason in candidate.reasons
    )


def test_competing_offline_reviews_offer_both_owners() -> None:
    """Two independently sufficient requests still need a priority decision."""
    owners = {"cops-network-segmentation-specialist", "cops-tls-crypto-specialist"}
    decision = route_request(
        "Draft an allowed traffic table from the approved network policy summary "
        "or check which TLS certificates expire first in the supplied inventory."
    )
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None
    assert decision.clarification
    assert {option["specialist_id"] for option in decision.clarification["options"]} == owners
    assert all(
        not reason.startswith("Matched complete request")
        for candidate in decision.ranked_candidates
        for reason in candidate.reasons
    )
