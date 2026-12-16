"""Clarify the single local sign-in assessment before reading supplied evidence."""

import json
import re
from argparse import Namespace

from cops.routing.detection_quality import matches_bundled_review, needs_suite_choice

_SIGNIN = re.compile(r"\b(?:sign(?:ed|ing)?[ -]?ins?|log(?:ged|ging)?[ -]?ins?)\b")
_ACCOUNT = re.compile(r"\b(?:accounts?|user activity)\b")
_ASSESS = re.compile(
    r"\b(?:unusual(?:ly)?|suspicious(?:ly)?|unexpected(?:ly)?|abnormal|anomal(?:y|ies|ous)|odd|risky?|"
    r"concerning|concerned|worried|legitimate|normal|out of (?:the ordinary|character)|(?:looks?|seems?|anything|something) off|"
    r"doesn'?t look right)\b"
)
# Match a question or instruction at a clause boundary. A statement such as
# "the sign-ins were unusual" contains the same keywords but requests no work.
_REQUEST = re.compile(
    r"(?:^|[.,?!:]\s*)(?:(?:please|first)\s+)?"
    r"(?:check|review|assess|flag|look at|use (?:the )?(?:whole|entire) (?:file|export)|compare|investigate|tell me|determine|verify|"
    r"i (?:want|need) to know|(?:can|could|would|will) you|is|are|was|were|did|does|do|should)\b"
)
# A terminal qualification can describe the answer to an assessment.
# Remove it only when checking for refusals and competing goals. An earlier
# "not" or "summarize" still blocks both the initial request and a retry.
_ANSWER_SUFFIX = re.compile(r"\s+(?:or not|and summarize (?:the |your )?findings)[.?!]?$")
_DECLINED = re.compile(r"\b(?:not|don'?t|never|ignore|avoid|leave .{0,40}unassessed)\b")
_DIFFERENT_TASK = re.compile(r"\b(?:how many|count|draft|summarize|list|which hours|what time)\b")
_LIVE_ACTION = re.compile(r"\b(?:live|disable|block|delete|revoke|reset|deploy|suspend|unlock)\b")
# A case assesses its entire input. A previous conversation or an unspecified
# slice cannot identify the intended records in this stateless command.
_LIMITED_SCOPE = re.compile(
    r"\b(?:that one|(?:we|you|i) (?:talked about|discussed|mentioned)|"
    r"(?:earlier|previous|last) (?:chat|conversation)|"
    r"(?:part|portion|subset|section|slice) of|only|"
    r"(?:first|last) \w+ (?:sign[ -]?ins?|logins?|records?|rows?))\b"
)
_WHOLE_SCOPE = re.compile(
    r"\b(?:(?:whole|entire) (?:file|export|dataset)|all (?:the |these )?"
    r"(?:sign[ -]?ins|log[ -]?ins|records|rows))\b"
)
# A leading purpose clause can identify the audience for an assessment.
# Keep all later mentions of a handoff subject to the alternate-goal check.
_HANDOFF_CONTEXT = re.compile(r"^for (?:a|the|my|our) (?:shift )?handoff, *")
_OTHER_GOAL = re.compile(
    r"\b(?:instead|without|except|rather than|how (?:do|can|should|to)|"
    r"what (?:is|does|are|should|do)|explain|define|handoff|"
    r"hand (?:it |this )?(?:over|off)|write a rule)\b"
)


def _normalize(text: str) -> str:
    """Decline long input as a whole instead of truncating a possible qualification."""
    return " ".join(text.casefold().replace("’", "'").split()) if len(text) <= 2000 else ""


def needs_new_request(text: str) -> bool:
    """Do not use an assessment reply to override a refusal or a different task."""
    query = _normalize(text)
    assessment = _ANSWER_SUFFIX.sub("", query)
    if (
        assessment != query
        and _REQUEST.search(assessment)
        and _SIGNIN.search(assessment)
        and _ASSESS.search(assessment)
    ):
        query = assessment
    return bool(not query or _DECLINED.search(query) or _DIFFERENT_TASK.search(query) or _LIVE_ACTION.search(query))


def asks_for_assessment(text: str) -> bool:
    """A file alone says nothing about the outcome the operator wants."""
    query = _normalize(text)
    return bool(
        not needs_new_request(text)
        and _REQUEST.search(query)
        and _SIGNIN.search(query)
        and _ASSESS.search(query)
        and not _LIMITED_SCOPE.search(query)
        and not _OTHER_GOAL.search(_HANDOFF_CONTEXT.sub("", query))
    )


def accepts_reply(question: str, reply: str | None) -> bool:
    """A reply may clarify intent, but only explicit scope can broaden a review."""
    if reply is None or needs_new_request(question) or not asks_for_assessment(reply):
        return False
    return not _LIMITED_SCOPE.search(_normalize(question)) or bool(_WHOLE_SCOPE.search(_normalize(reply)))


def needs_signin_guidance(text: str) -> bool:
    """Leave supported Detection Quality requests with their existing coordinator."""
    if matches_bundled_review(text) or needs_suite_choice(text):
        return False
    query = _normalize(text)
    return bool(_SIGNIN.search(query) or _ACCOUNT.search(query))


def request_signin_input(args: Namespace) -> int:
    """Offer one question, then give instructions without echoing private text or paths."""
    if needs_new_request(args.query) or (args.reply is not None and needs_new_request(args.reply)):
        guidance = "The records were not reviewed. No case was created."
        if any(_LIVE_ACTION.search(_normalize(text)) for text in (args.query, args.reply or "")):
            guidance += " This workflow cannot access live services or change accounts."
        else:
            guidance += " This workflow only assesses unusual sign-in activity."
        print(json.dumps({"status": "input_required", "message": guidance}, indent=2) if args.json else guidance)
        return 2
    clear = asks_for_assessment(args.query) if args.reply is None else accepts_reply(args.query, args.reply)
    question = (
        "Which redacted local sign-in export should I review for unusual activity?"
        if clear
        else "What should I check about the account, such as whether the sign-ins look unusual?"
    )
    if not clear and args.entra_export is None and _SIGNIN.search(_normalize(args.query)):
        question = "Which redacted local sign-in export and concern should I use for the review?"
    guidance = "Repeat the original request."
    confirm_scope = not clear and _LIMITED_SCOPE.search(_normalize(args.query))
    if confirm_scope:
        question = "Should I assess the entire export for unusual sign-ins, or will you supply a narrower export?"
        guidance += ' Supply only the intended records and add --reply "Review all sign-ins for unusual activity."'
    elif not clear:
        guidance += ' For an unusual sign-in review, add --reply "Check these sign-ins for unusual activity."'
    if args.entra_export is None:
        guidance += " Supply --entra-export FILE --output NEW_DIRECTORY."
    elif not confirm_scope:
        guidance += " Keep the same file and output options."
    result = {"status": "input_required", "message": guidance}
    if args.reply is None:
        result.update(status="clarification_required", question=question, message=question + "\n" + guidance)
    print(json.dumps(result, indent=2) if args.json else result["message"])
    return 2
