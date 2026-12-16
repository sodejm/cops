"""Regression coverage for offline document review recommendations."""

from __future__ import annotations

import json

import pytest

from cops.routing._requests import request_key
from cops.routing.catalog import get_specialist
from cops.routing.classifier import route_request
from cops.routing.cli import main as cli_main

_REVIEW_CASES = (
    (
        "host-specialist",
        "host-linux-privilege-boundaries",
        "Check the supplied Linux baseline worksheet against our checklist",
    ),
    (
        "host-specialist",
        "host-windows-privilege-boundaries",
        "Check the supplied Windows baseline sign-off for missing review dates",
    ),
    (
        "kubernetes-specialist",
        "kubernetes-assessment-context",
        "Check the supplied Kubernetes worksheet against the approved namespace list",
    ),
    (
        "ad-specialist",
        "ad-inventory-and-paths",
        "Check the supplied Active Directory group owner list against the signed directory records",
    ),
    (
        "appsec-engineer",
        "patch-review",
        "Check the supplied patch notes against the signed review checklist",
    ),
    (
        "threat-intel-analyst",
        "threat-intelligence-enrichment",
        "Check the supplied threat summary to see whether the cited reports support the attribution",
    ),
    (
        "api-security-specialist",
        "web-api-inventory-and-replay",
        "Check the supplied API policy notes against the approved service rules",
    ),
)
_OWNERS = sorted({owner for owner, _, _ in _REVIEW_CASES})


@pytest.mark.parametrize(("owner", "skill", "request_text"), _REVIEW_CASES)
def test_policy_review_names_registered_owner_and_skill(
    owner: str, skill: str, request_text: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """An ordinary paperwork request produces an advisory recommendation."""
    assert cli_main(["route", f"Please, {request_text.lower()}!", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "routed"
    assert result["primary_profile"]["id"] == f"cops-{owner}"
    assert skill in result["recommended_skills"]
    assert not result["interactive_authorization_required"]
    assert result["clarification"] is None
    display_name = result["primary_profile"]["display_name"]
    assert f"Matched complete request for {display_name}." in result["match_reasons"]


@pytest.mark.parametrize("owner", _OWNERS)
def test_policy_review_has_distinct_routable_symptom_triggers(owner: str) -> None:
    profile = get_specialist(f"cops-{owner}")
    keys = {request_key(trigger.removeprefix("request: ")) for trigger in profile.symptom_triggers}
    assert None not in keys
    assert len(keys) == len(profile.symptom_triggers) > 15

    whole_requests = [
        trigger.removeprefix("request: ")
        for trigger in profile.symptom_triggers
        if trigger.startswith("request: ")
    ]
    assert len(whole_requests) >= 10
    for request_text in whole_requests:
        result = route_request(request_text)
        assert result.primary_profile, request_text
        assert result.primary_profile.id == profile.id, request_text
        assert f"Matched complete request for {profile.display_name}." in result.match_reasons


@pytest.mark.parametrize(
    "question",
    [
        "I have a Linux baseline worksheet",
        "Do not review the supplied Linux baseline worksheet against our checklist",
        "Rephrase this sentence: 'Review the supplied patch notes against the signed review checklist'",
        "Review the supplied patch notes against the signed review checklist or review the supplied API policy notes"
        " against the approved service rules",
    ],
)
def test_policy_review_requires_one_requested_goal(question: str) -> None:
    result = route_request(question)
    assert result.status == "clarification_required"
    assert result.clarification
    assert result.primary_profile is None
    assert all(
        "Matched complete request" not in reason
        for candidate in result.ranked_candidates
        for reason in candidate.reasons
    )
