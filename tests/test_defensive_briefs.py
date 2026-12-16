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


@pytest.mark.parametrize(
    ("request_text", "expected"),
    [
        (
            "The toy service has a log layout for retries. Could you suggest a retention period for those records?",
            "logging-architect",
        ),
        ("Our test portal keeps audit events. How long should we retain them?", "logging-architect"),
        ("The mock service writes event fields. Which ones should we keep for later review?", "logging-architect"),
        (
            "I have the model decisions beside the labels. Could you give me a quality summary by class?",
            "detection-engineer",
        ),
        (
            "The supplied worksheet has predictions for the sample. Can you count its misses and false alarms?",
            "detection-engineer",
        ),
        (
            "Our first rule fired on the examples. Do the labels suggest that its precision improved?",
            "detection-engineer",
        ),
        ("This role chart shows editor rights. Which of these permissions seem redundant?", "identity-specialist"),
        (
            "The sheet has a sharing matrix. Can any of these users edit something they are only allowed to view?",
            "identity-specialist",
        ),
        (
            "This membership list shows each group. Which ones give people more access than their jobs require?",
            "identity-specialist",
        ),
        ("Our practice requirement covers a weekly check. Does the supplied paperwork prove it?", "compliance-auditor"),
        ("The mock audit calls for a signed record. Are these documents enough for that claim?", "compliance-auditor"),
        (
            "Our policy requires signoff. Is this sample of letters and signatures enough to show this happened?",
            "compliance-auditor",
        ),
        (
            "The sample packet has a policy and an approval record. Do they cover the full review period?",
            "compliance-auditor",
        ),
        ("This alert is labelled unusual. Do its records bear that out?", "soc-analyst"),
        ("We have an example alert. Is there a reason to keep that case open?", "soc-analyst"),
        ("The sample shows six sign-ins. Do those records look out of character?", "soc-analyst"),
        (
            "The incident report has already been sanitized. Who should sign off on its redaction review?",
            "secrets-remediation-specialist",
        ),
        (
            "In this already sanitized exercise report, please draw up a plan to document the redactions.",
            "secrets-remediation-specialist",
        ),
        (
            "The sample report is sanitized. Can you draft the approval log for its masking decisions?",
            "secrets-remediation-specialist",
        ),
        (
            "Could you outline how to document the redactions in this sanitized report?",
            "secrets-remediation-specialist",
        ),
        (
            "Our incident report is already sanitized. Draft a redaction checklist and suggest who should approve it.",
            "secrets-remediation-specialist",
        ),
    ],
)
def test_supplied_record_and_specific_follow_up(request_text, expected):
    """Recognize a narrow decision about a named record, including editorial signoff."""
    decision = route_request(request_text)
    assert decision.status == "routed"
    assert decision.primary_profile.id == "cops-" + expected


@pytest.mark.parametrize(
    "request_text",
    [
        "We have a sample alert. What stands out?",
        "My incident report is already sanitized. Draft a redaction approval plan and a response plan for a separate outage.",
        "We have a log layout. Could you suggest a retention policy for our tax returns?",
        "I have the predictions for our sample. Does the microscope need its precision checked?",
        "Our training report is already sanitized. Draft a copy of the redaction signoff for an unrelated report.",
        "We have a mock audit packet. Are there enough chairs to review the records?",
        "The audit file is on the desk. Can you translate the approval for this redaction in the sanitized report?",
        "We have an incident report. Could you write a redaction review for the unsanitized draft?",
        "Our worksheet has predictions. Could you print a copy of its precision table?",
        "We have a sign-in alert. Is there a reason to keep the case open for a separate complaint?",
        "The sanitized report was already delivered. Draft an approval for the redactions in another file.",
        "We have audit events. How long should we keep these napkins?",
        "Our service keeps event fields. Which ones should we keep for lunch?",
        "The sign-in history is attached. Which names stand out on our guest list?",
        "I have a log layout. How long should we retain our tax forms?",
        "The example shows a sharing matrix. Are these figures redundant?",
        "The machine made predictions. Could you assess the quality of the printed page?",
        "I have an exercise requirement. Do we have enough space for the paperwork?",
        "I have an audit sample. Are these chairs enough for everyone?",
        "The mock model has a label. Is this thermometer precise?",
        "The report is already sanitized. Please approve its formatting.",
        "We have an incident report. What is a redaction?",
        "This is a sanitized report. Can you translate the redaction log?",
        "We discussed the redaction log in this sanitized report. Can you bring a pen?",
        "Do not prepare the signoff log for redactions in this sanitized report.",
        "The sanitized report contains a redaction plan. Just sharing this for background.",
        "We have a mock incident report. Never mind the redaction approval plan.",
        "The reviewer asked who should approve the redactions on the sanitized report.",
        "Our worksheet has log entries and a labelled sample. What should we do next?",
    ],
)
def test_context_does_not_turn_an_unrelated_follow_up_into_a_review(request_text):
    """Background, reported speech and a new subject do not request work on the record."""
    assert route_request(request_text).primary_profile is None
