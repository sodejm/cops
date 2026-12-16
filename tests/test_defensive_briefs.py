"""Require a distinct subject and requested result for short review briefs."""

import pytest

from cops.routing import route_request


@pytest.mark.parametrize(
    ("request_text", "expected"),
    [
        ("Do any entries in this sample of staff logins stand out?", "soc-analyst"),
        ("Which of these login records stands out from the rest?", "soc-analyst"),
        ("Could you make sense of the attached sign-in history?", "soc-analyst"),
        ("Is this group of logins out of character for the account?", "soc-analyst"),
        ("For our mock outage, plan how to keep customers informed.", "incident-responder"),
        ("I need a timeline of messages for staff during a service disruption.", "incident-responder"),
        ("Can you tell us when to brief management in this tabletop?", "incident-responder"),
        ("Need a KQL summary of sample orders by month.", "sentinel-kql-engineer"),
        ("In Kusto, how would I group this toy table by year?", "sentinel-kql-engineer"),
        ("Which permissions conflict with the job description?", "identity-specialist"),
        ("Do these grants match the responsibilities in our role chart?", "identity-specialist"),
        ("Which users in this access grid can both submit and approve invoices?", "identity-specialist"),
        ("What should the dispatcher log when a batch job fails?", "logging-architect"),
        ("Propose a logging schema for failed bookings.", "logging-architect"),
        ("Can you design a log format for the reservation process?", "logging-architect"),
        ("How does the detector perform against the labels?", "detection-engineer"),
        ("From these marked cases, how many positives did the rule miss?", "detection-engineer"),
        ("Please report the accuracy of the predictions by class.", "detection-engineer"),
        ("Do these dates cover the period in our audit requirement?", "compliance-auditor"),
        ("Can these records establish that we met the policy?", "compliance-auditor"),
        ("Are the documents adequate for the assessor?", "compliance-auditor"),
    ],
)
def test_named_subject_and_decision(request_text, expected):
    """An explicit deliverable is enough without a memorized example."""
    decision = route_request(request_text)
    assert decision.status == "routed"
    assert decision.primary_profile.id == "cops-" + expected


@pytest.mark.parametrize(
    "request_text",
    [
        "Please translate this draft logging schema into German.",
        "Can you alphabetize the logging layout?",
        "Could you fix the formatting of the incident communication plan?",
        "Where can I find the log format document?",
        "How many pages are in the logging schema?",
        "Can you email the notification plan for this outage?",
        "Can you design an icon for the audit log retention policy?",
        "Can you shorten the incident status summary for a slide?",
        "In our training guide, the lesson on log format starts on what page?",
        "Just checking if we have a logging layout.",
        "Do you have a copy of the incident notification plan?",
        "Copy this example logging schema into the appendix.",
        "Can you translate the quality score of this detector into Spanish?",
        "Would you make the login buttons stand out?",
        "Please make sense of my login form design.",
        "How can I make my login stand out on the welcome page?",
        "Can you make sense of this novel about logins?",
        "The sign-in was fine, can you make sense of my notes on fonts?",
        "Can you report the file size of the logging schema?",
        "Is this an accurate translation of our logging layout?",
        "Does the outage notification plan contain a typo?",
        "Are the figures from the detector accuracy report in editable format?",
        "Should the palette of our incident communication plan be green or blue?",
        "Can you make sense of the spelling of the word login?",
        "Do the labels match the colors on this chart?",
        "Which job description should we use for this hiring event?",
        "I have the role chart. Can you correct the spelling?",
        "Can you make sense of this note about the login page design?",
        "The sign-in history is attached. Which font stands out in our brochure?",
        "Please translate this login history into French.",
        "Please design a new look for the sign-in form.",
        "Our outage is resolved. Can you plan the messages for a birthday party?",
        "I have a report on log formats. What is the file size?",
        "Does this log mention a booking?",
        "We keep our totals by month in Kusto. Can you format this letter?",
        "Which training class should I enroll in?",
        "Our audit records are ready. Do the meeting dates cover the holidays?",
        "The file contains labelled alerts. Can you make a slide deck?",
        "Do not assess the quality of this detector against the labels.",
        "The customer asked which of the sign-ins looks out of character.",
    ],
)
def test_context_cannot_supply_an_unasked_decision(request_text):
    """Incidental context and reported instructions remain advisory abstentions."""
    decision = route_request(request_text)
    assert decision.primary_profile is None
