"""Administrative decisions about supplied records can identify an advisor."""

import pytest

from cops.routing import route_request
from cops.routing._outcomes import requested_outcomes


@pytest.mark.parametrize(
    ("owner", "request_text"),
    (
        ("kubernetes-specialist", "Check whether our Kubernetes handover notes agree with the review sheet."),
        ("api-security-specialist", "Tell me if our API policy matches these requirements."),
        ("cloud-posture-specialist", "Report the owners and dates from the cloud service inventory."),
        ("host-specialist", "Which entries in this Linux baseline register need a review date?"),
        ("ad-specialist", "Which teams on the Active Directory roster lack reviewers?"),
        ("forensic-collector", "Make a timeline from our test event logs."),
        ("tls-crypto-specialist", "Group the rows from our TLS renewal sheet by owner."),
        ("network-segmentation-specialist", "Report the review dates and owners in our network policy register."),
        ("api-security-specialist", "From the attached API review notes, report the missing approvals."),
        ("network-segmentation-specialist", "Which network zones on the attached sheet have no reviewer?"),
        ("host-specialist", "Based on the Linux baseline approval log, which entries lack a review date?"),
        ("tls-crypto-specialist", "Using the TLS renewal calendar, please group entries by owner."),
        ("ad-specialist", "In these Active Directory approval records, which rows still need sign-off?"),
        ("kubernetes-specialist", "Review our K8s namespace notes against the signed policy."),
        ("appsec-engineer", "Check which application patches in the ledger need a sign-off."),
        ("cloud-posture-specialist", "Use our cloud policy worksheet to prepare a coverage summary."),
        ("forensic-collector", "Make a timeline of the timestamps in the supplied test event logs."),
        ("supply-chain-specialist", "Which release dates are missing in the artifact provenance ledger?"),
        ("secrets-remediation-specialist", "I'd like a review summary from our masked remediation register."),
        ("threat-intel-analyst", "Show the citations for each threat claim on this worksheet."),
        ("ad-specialist", "Report the backup owners of each Active Directory group on this signed roster."),
        ("api-security-specialist", "I need a summary of the approvals in our attached API policy register."),
        ("cloud-posture-specialist", "Please prepare a coverage summary from the cloud service records by month."),
        ("host-specialist", "Which Linux baseline receipts on our two lists still need an approval date?"),
        ("kubernetes-specialist", "Turn our Kubernetes change notes into a list of pending approvals by week."),
        ("tls-crypto-specialist", "List the expiry dates on the TLS renewal sheet, year by year."),
        ("ad-specialist", "Who is recorded as the reviewer of each Active Directory group on our list?"),
        ("api-security-specialist", "Do our API rules match the approved requirements?"),
        ("cloud-posture-specialist", "Turn the attached cloud policy forms into a coverage report."),
        ("host-specialist", "Tell me which Windows baseline records in our ledger need signatures."),
        ("kubernetes-specialist", "Please group the attached Kubernetes change forms by reviewer."),
        ("tls-crypto-specialist", "Make a list of expiration dates for these TLS certificates in our log."),
        ("ad-specialist", "Which signatures are missing from the Active Directory worksheet?"),
        ("api-security-specialist", "Which dates are missing from our API register?"),
        ("appsec-engineer", "Compare our application patch records against the approval ledger."),
        ("cloud-posture-specialist", "Please list the owners in the cloud policy register."),
        ("forensic-collector", "Could you summarize the timestamps in these test logs?"),
        ("host-specialist", "Compare the supplied Windows baseline notes with the signed checklist."),
        ("kubernetes-specialist", "Which Kubernetes handover entries lack an owner?"),
        ("network-segmentation-specialist", "List the review dates on the network zone worksheet."),
        ("secrets-remediation-specialist", "Check our redacted remediation log for missing signoffs."),
        ("supply-chain-specialist", "Which build provenance entries have no reviewer?"),
        ("threat-intel-analyst", "Summarise the sources in this threat briefing."),
        ("tls-crypto-specialist", "Which TLS inventory rows lack a renewal date?"),
    ),
)
def test_administrative_question_identifies_advisor(owner: str, request_text: str) -> None:
    """Only the usual single outcome credit applies, before any optional fallback."""
    calls = []
    result = route_request(
        request_text,
        optional_classifier=calls.append,
        classifier_model="unused",
        classifier_deadline_ms=100,
        classifier_token_budget=100,
    )
    assert not calls
    assert result.status == "routed"
    assert result.primary_profile and result.primary_profile.id == f"cops-{owner}"
    assert sum(reason.startswith("Matched topic and requested outcome") for reason in result.match_reasons) == 1
    assert not result.interactive_authorization_required


@pytest.mark.parametrize(
    "request_text",
    (
        "If our API guide matches the policy.",
        "Whether the API register agrees with the worksheet.",
        "Review the API guide and the checklist.",
        "Check the API register and these reports.",
        "Review the API guide to the checklist.",
        "Check whether the API guide needs better grammar.",
        "Group the rows from our TLS renewal sheet or the API register by owner.",
        "Report the owners and the colors from the cloud service inventory.",
        "Which teams on the volunteer roster need an API guide?",
        "Make a timeline for the API team.",
        "From the API guide, should I install a file?",
        "For the TLS worksheet, do not prepare a renewal report.",
        "In these Windows baseline notes, group entries by font.",
        "Using this cloud policy worksheet, compare the grammar.",
        "Use the Kubernetes worksheet to run these commands.",
        "Use the API report to decide between TLS and cloud policy notes.",
        "In the API guide, which TLS entries lack sign-off?",
        "Use our cloud policy table or our API guide to draft a coverage summary.",
        "Which network zones should I use?",
        "From the API register, report the missing dates unless I change my mind.",
        "Review our K8s namespace notes against the TLS calendar.",
        "Should I install a new file for this API?",
        "Please check the grammar of this API guide.",
        "Compare the fonts in these Kubernetes notes and the signed checklist.",
        "Please put the API register in alphabetical order.",
        "Who should write the next threat briefing?",
        "Compare our lunch receipts with the ledger for the API team.",
        "Which dates are missing from our calendar? The API register is nearby.",
        "For the Kubernetes team, which dates are missing from our volunteer list?",
        "Which dates are missing from our API register or TLS inventory?",
        "Should I compare the Linux baseline notes with the worksheet or take a break?",
        "Compare the cloud policy worksheet with the API register.",
        "List the owners in the API register and send them a reminder.",
        "Which TLS certificates need approval?",
        "Which Active Directory groups have an owner?",
        "Please group the attached Kubernetes change forms by font.",
        "Turn the attached cloud policy forms into a party invitation.",
        "Do our API rules match the latest news?",
        "They want a list of expiration dates for these TLS certificates in our log.",
        "Report for the API team.",
        "Group owner in the Active Directory worksheet.",
        "A report of missing approvals in our cloud policy register.",
        "Report the cloud service notes by month.",
        "I need a summary of API.",
        "List the reviewers on the API policy register by party preference.",
        "Which Kubernetes forms need a new font?",
        "Group the API list by date, forget it.",
        "Run the commands from the API guide.",
        "Check our TLS register.",
        "Here is the API register.",
        "Which dates are missing from our register?",
        "Does the API register contain the text 'which dates are missing'?",
        "They asked which dates are missing from our API register.",
        "Do not list the owners in the API guide.",
        "List the owners in the API guide. Actually, stop.",
        "List the owners in the API guide, but wait for my approval.",
        "List the owners in the API guide, just kidding.",
        "List the owners in the API guide as a grammar exercise.",
        "List the owners in the API guide.txt",
    ),
)
def test_no_administrative_outcome_without_a_single_record_review(request_text: str) -> None:
    """Declines, context, alternatives and other goals earn no extra credit."""
    assert not requested_outcomes(request_text)
    assert route_request(request_text).primary_profile is None
