"""Clarify the single local sign-in assessment before reading supplied evidence."""

import json
import re
from argparse import Namespace

from cops.routing.detection_quality import matches_bundled_review, needs_suite_choice

_SIGNIN = re.compile(r"\b(?:sign(?:ed|ing)?[ -]?ins?|log(?:ged|ging)?[ -]?ins?)\b")
_ACCOUNT = re.compile(r"\b(?:accounts?|user activity)\b")
_ASSESS = re.compile(
    r"\b(?:unusual(?:ly)?|suspicious(?:ly)?|unexpected(?:ly)?|abnormal|anomal(?:y|ies|ous)|odd|risky?|"
    r"concerning|concerned|worried|legitimate|normal|out of the ordinary|(?:looks?|seems?|anything|something) off|"
    r"doesn'?t look right)\b"
)
_REQUEST = re.compile(
    r"\b(?:check|review|assess|compare|investigate|tell me|determine|verify|whether|"
    r"is|are|was|were|did|does|do|should|looks?|seems?)\b"
)
_OTHER_GOAL = re.compile(
    r"\b(?:not|don'?t|never|instead|without|ignore|avoid|except|rather than|how (?:do|can|should|to)|live|"
    r"what (?:is|does|are|should|do)|explain|define|disable|block|delete|revoke|reset|deploy|handoff|"
    r"hand (?:it |this )?(?:over|off)|write a rule)\b"
)


def _normalize(text: str) -> str:
    """Decline long input as a whole instead of truncating a possible qualification."""
    return " ".join(text.casefold().replace("’", "'").split()) if len(text) <= 2000 else ""


def asks_for_assessment(text: str) -> bool:
    """A file alone says nothing about the outcome the operator wants."""
    query = _normalize(text)
    return bool(
        _REQUEST.search(query) and _SIGNIN.search(query) and _ASSESS.search(query) and not _OTHER_GOAL.search(query)
    )


def needs_signin_guidance(text: str) -> bool:
    """Leave supported Detection Quality requests with their existing coordinator."""
    if matches_bundled_review(text) or needs_suite_choice(text):
        return False
    query = _normalize(text)
    return bool(_SIGNIN.search(query) or _ACCOUNT.search(query))


def request_signin_input(args: Namespace) -> int:
    """Offer one question, then give instructions without echoing private text or paths."""
    clear = asks_for_assessment(args.reply if args.reply is not None else args.query)
    question = (
        "Which redacted local sign-in export should I review for unusual activity?"
        if clear
        else "What should I check about the account, such as whether the sign-ins look unusual?"
    )
    guidance = "Repeat the original request."
    if not clear:
        guidance += ' For an unusual sign-in review, add --reply "Check these sign-ins for unusual activity."'
    if args.entra_export is None:
        guidance += " Supply --entra-export FILE --output NEW_DIRECTORY."
    else:
        guidance += " Keep the same file and output options."
    result = {"status": "input_required", "message": guidance}
    if args.reply is None:
        result.update(status="clarification_required", question=question, message=question + "\n" + guidance)
    print(json.dumps(result, indent=2) if args.json else result["message"])
    return 2
