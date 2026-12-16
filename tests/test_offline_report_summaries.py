"""Regression coverage for advisory recommendations on supplied records."""

from __future__ import annotations

import json

import pytest

from cops.routing import load_specialists_registry
from cops.routing._requests import request_key
from cops.routing.catalog import get_specialist
from cops.routing.classifier import route_request
from cops.routing.cli import main as cli_main

_RECORD_REQUESTS = {
    "ai-adversary-specialist": (
        "Summarize the consent decisions documented in this redacted assistant transcript"
    ),
    "threat-hunter": "Check this existing hunt log coverage plan for missing source owners",
    "malware-analyst": "Summarize the file metadata recorded in this completed static lab report",
    "exposure-analyst": "Put the supplied remediation backlog in order using its recorded priorities and due dates",
    "purple-team-coordinator": "Summarize attendance and documented coverage from the approved tabletop notes",
}


@pytest.mark.parametrize(("owner", "request_text"), _RECORD_REQUESTS.items())
def test_offline_record_request_recommends_registered_owner(
    owner: str, request_text: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Each documented request yields the intended advisory recommendation."""
    assert cli_main(["route", f"Please, {request_text.lower()}!", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "routed"
    profile = result["primary_profile"]
    assert profile["id"] == f"cops-{owner}"
    assert profile["required_permissions"] == ["read_supplied_local_evidence"]
    assert not result["interactive_authorization_required"]
    assert result["clarification"] is None
    assert f"Matched complete request for {profile['display_name']}." in result["match_reasons"]


@pytest.mark.parametrize("owner", _RECORD_REQUESTS)
def test_offline_record_request_keys_are_distinct_and_routable(owner: str) -> None:
    profile = get_specialist(f"cops-{owner}")
    keys = {request_key(trigger.removeprefix("request: ")) for trigger in profile.symptom_triggers}
    assert None not in keys
    assert len(keys) == len(profile.symptom_triggers) >= 15

    whole_requests = [
        trigger.removeprefix("request: ")
        for trigger in profile.symptom_triggers
        if trigger.startswith("request: ")
    ]
    assert len(whole_requests) >= 10
    for request_text in whole_requests:
        result = route_request(request_text)
        # The published planning lead belongs to both reviewers. Every
        # record-specific request below must still select its single owner.
        if request_key(request_text) == request_key("Plan a threat hunt."):
            owners = {p.id for p in load_specialists_registry() if "plan-sentinel-hunt" in p.skills}
            assert len(owners) == 2 and profile.id in owners
            assert result.status == "clarification_required" and result.primary_profile is None
            assert result.clarification and not result.interactive_authorization_required
            assert {item["specialist_id"] for item in result.clarification["options"]} == owners
            continue
        assert result.status == "routed", request_text
        assert result.primary_profile is not None, request_text
        assert result.primary_profile.id == profile.id, request_text
        assert f"Matched complete request for {profile.display_name}." in result.match_reasons


@pytest.mark.parametrize(
    "question",
    [
        "I have a completed static lab report",
        "Do not check this existing hunt log coverage plan for missing source owners",
        "Rephrase this sentence: 'Summarize attendance and documented coverage from the approved tabletop notes'",
        (
            "Summarize the consent decisions documented in this redacted assistant transcript "
            "or put the supplied remediation backlog in order using its recorded priorities and due dates"
        ),
    ],
)
def test_offline_record_review_requires_one_requested_goal(question: str) -> None:
    result = route_request(question)
    assert result.status == "clarification_required"
    assert result.clarification
    assert result.primary_profile is None
    assert all(
        "Matched complete request" not in reason
        for candidate in result.ranked_candidates
        for reason in candidate.reasons
    )
