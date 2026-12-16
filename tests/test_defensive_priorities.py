"""Resolve explicit competing outcomes before asking a provider."""

import pytest

from cops.routing import route_request


@pytest.mark.parametrize(
    "prompt",
    [
        "Please choose between reviewing account grants and collecting evidence for our audit.",
        "Is this about access permissions or missing audit evidence?",
        "Can you tell whether this is about role assignments or our audit evidence?",
        "Look over our logging policy and also check for a suspicious login. Give equal attention to both.",
        "Could you own the weekly access review and audit whether each change had approval as well?",
        "Review our Microsoft Sentinel rule and also prepare audit evidence.",
        "Can you check my unusual login? I also need you to review the logging design.",
        "Help me decide between an audit review and tracing the suspicious sign-in.",
        "I need two separate reviews. Check my unusual login and audit our access controls.",
    ],
)
@pytest.mark.parametrize("kinds", [(), ("policy-document",)])
def test_explicit_priority_requires_a_user_choice(prompt: str, kinds: tuple[str, ...]) -> None:
    """The intake must preserve a compound request without picking a winner."""
    calls = []

    def classify(request):
        calls.append(request)
        return None

    result = route_request(
        prompt,
        input_kinds=kinds,
        optional_classifier=classify,
        classifier_model="test-model",
        classifier_deadline_ms=500,
        classifier_token_budget=20,
    )
    assert not calls
    assert result.status == "clarification_required"
    assert result.primary_profile is None
    assert result.clarification
    if not kinds:
        assert "priorit" in result.clarification["question"]


@pytest.mark.parametrize(
    "prompt",
    [
        "Review our Microsoft Sentinel rule for spelling or syntax.",
        "Can you check if my unusual sign-in was from a new device or location?",
        "Help me choose between a daily and a weekly schedule for this Microsoft Sentinel rule.",
        "Review the Microsoft Sentinel rule and also explain its output.",
        "Review our Microsoft Sentinel rule and check its syntax as well.",
        "Review our Microsoft Sentinel rule and also check the field names.",
        "Review the Microsoft Sentinel rule and also check whether the time window is right.",
        "Review the Microsoft Sentinel rule and also compare its two versions.",
    ],
)
def test_one_review_can_have_related_steps(prompt: str) -> None:
    """Related actions on one input or a choice of details can share a review."""
    result = route_request(prompt)
    assert result.status == "routed"
    assert result.primary_profile
    assert result.primary_profile.id == ("cops-soc-analyst" if "sign-in" in prompt else "cops-sentinel-kql-engineer")
