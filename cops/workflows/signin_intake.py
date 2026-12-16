"""Clarify the single local sign-in assessment before reading supplied evidence."""

import json
import re
from argparse import Namespace

from cops.routing.detection_quality import matches_bundled_review, needs_suite_choice

_SIGNIN = re.compile(r"\b(?:sign(?:ed|ing)?[ -]?ins?|log(?:ged|ging)?[ -]?ins?)\b")
_ACCOUNT = re.compile(r"\b(?:accounts?|user activity)\b")
_ASSESS = re.compile(
    r"\b(?:unusual(?:ly)?|suspicious(?:ly)?|unexpected(?:ly)?|abnormal|anomal(?:y|ies|ous)|odd|risky?|"
    r"concerning|concerned|worried|legitimate|normal|ordinary|routine|strange|questionable|business as usual|"
    r"stands? out|rais(?:e|es|ed) (?:any )?eyebrows|out[ -]of[ -](?:the[ -]ordinary|character)|"
    r"(?:looks?|seems?|anything|something) off|"
    r"doesn'?t look right|(?:needs?|warrants?|merits?) (?:a )?follow[ -]?up|"
    r"worth following up|should (?:we |i )?follow up on)\b"
)
# Match a question or instruction at a clause boundary. A statement such as
# "the sign-ins were unusual" contains the same keywords but requests no work.
_REQUEST = re.compile(
    r"(?:^|[.,?!:]\s*)(?:(?:please|first)\s+)?"
    r"(?:check|review|assess|flag|(?:(?:take|have) a )?look at|use (?:the )?(?:whole|entire) (?:file|export)|"
    r"compare|investigate|tell me|let me know|give me (?:a |your )?(?:view|assessment|read)|determine|verify|"
    r"i(?:'d like| would like| want| need) (?:to know|an? (?:read|check|unusual[ -]activity check))|"
    r"we should (?:look at|review|check)|"
    r"(?:can|could|would|will) you|is|are|was|were|did|does|do|should)\b"
)
# A terminal qualification can describe the answer to an assessment.
# Remove it only when checking for refusals and competing goals. An earlier
# "not" or "summarize" still blocks both the initial request and a retry.
_ANSWER_SUFFIX = re.compile(r"\s+(?:or not|and summarize (?:the |your )?findings)[.?!]?$")
# First-person uncertainty about a record is different from a refusal to
# review it. Exempt only the specific context, then check the rest for a veto.
_UNFAMILIAR_SIGNIN = re.compile(
    r"\bi (?:don'?t|do not) recogni[sz]e (?:the|this|that|these|those|my) "
    r"(?:account )?(?:sign[ -]?ins?|log[ -]?ins?)\b"
)
_UNCERTAIN_SCOPE = re.compile(
    r"\bi(?:(?:'m| am) not (?:sure|clear)| (?:don'?t|do not) know) "
    r"(?:which|(?:whether|if) (?:(?:i|we|you) (?:mean|meant)|that(?:'s| is) (?:meant|supposed) to|"
    r"to (?:include|stick to|focus on)))\b"
)
# A scope without filters does not decline a review. Leave any other
# negative in the same request intact, including a final "actually, no".
_NO_FILTER = re.compile(r"\bno (?:(?:time|event|record) (?:or (?:time|event|record) )?)?filters?\b")
_DECLINED = re.compile(
    r"\b(?:not|don'?t|never|ignore|avoid|leave .{0,40}unassessed|pause|stop|cancel|decline|hold off|"
    r"wait|disregard|abort|withdraw|never mind|scratch that|changed (?:my|our) mind|no|nope)\b"
)
_DIFFERENT_TASK = re.compile(
    r"\b(?:how many|count|draft|summarize|list|which hours|what time|"
    r"follow up with|contact|notify|send|e-?mail)\b"
)
_LIVE_ACTION = re.compile(r"\b(?:live|disable|block|delete|revoke|reset|deploy|suspend|unlock)\b")
# A case assesses its entire input. A previous conversation or an unspecified
# slice cannot identify the intended records in this stateless command.
_LIMITED_SCOPE = re.compile(
    r"\b(?:that one|(?:we|you|i) (?:talked about|discussed|mentioned|(?:were|was) (?:talking about|discussing))|"
    r"or|once|when [^,.?!]{0,36}\b(?:ready|approve[ds]?|approval|authori[sz]ed|permission|confirm|say|ask)|"
    r"(?:earlier|previous|last) (?:chat|conversation)|"
    r"(?:part|portion|subset|section|slice) of|only|focus on|stick to|"
    r"^should (?:i|we) (?:check|review|assess|use|include)|"
    r"maybe|perhaps|if|unless|provided that|subject to|pending (?:approval|permission))\b"
)
# In "tell me if these logins seem odd", "if" introduces the question.
# A second "if" may still place a condition on permission to read.
_ASSESSMENT_IF = re.compile(r"\b(?:tell me|know|check|see|determine|verify|assess|say|decide) if\b")
# A choice of assessment outcomes ("normal or suspicious") does not
# introduce a choice of records. Other alternatives need clarification.
_ANSWER_CHOICES = re.compile(rf"{_ASSESS.pattern} or {_ASSESS.pattern}")
# "All" can quantify a subset. Detect selectors anywhere in the request,
# including after the assessment goal and in a one-record reply. We never
# open the file to infer whether a requested boundary happens to match it.
_TIME_SCOPE = re.compile(
    r"\b(?:before|after|earlier|later|prior to|since|until|till|through|between|within|up to|as of|"
    r"during|around|starting|ending|yesterday|today|tonight|overnight|recent(?:ly)?|"
    r"(?:this|last|past|previous|next) (?:\w+ )?(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?|"
    r"mornings?|afternoons?|evenings?|nights?|weekends?)|"
    r"(?:mon|tues|wednes|thurs|fri|satur|sun)day|\d{1,2} ?[ap]m)\b|"
    r"\d{1,2}:\d{2}|\d{4}[-/]\d{1,2}[-/]\d{1,2}"
)
_RECORD = r"(?:sign[ -]?ins?|log[ -]?ins?|records?|rows?|events?|attempts?|entries|entry)"
_RECORD_SCOPE = re.compile(
    r"\b(?:exclude|excluding|omit|skip|except|other than|apart from|(?:restrict|limit)(?:ed)? to|"
    r"leave out|leaving out|matching|where|whose|failed|successful|latest|earliest|newest|oldest|from|"
    rf"(?:first|last|second|third|fourth|fifth|top|bottom|\d+(?:st|nd|rd|th)) (?:\w+ )?{_RECORD}|"
    rf"{_RECORD} (?:with|without|on|by|at|in|that|which|(?:#|number )?\d+))\b"
)
# Distinguish "from this file" from "from London". Removing just the
# source reference leaves any following condition attached to the record.
_SOURCE_REFERENCE = re.compile(
    r"(?:^| )(?:in|from) (?:(?:the|this|these|my|our) )?"
    r"(?:(?:supplied|attached|uploaded|provided|local|redacted|entire|whole|full) ){0,2}"
    r"(?:file|report|export|records|evidence|dataset|attachment|log|it)\b"
)
# A leading description of the supplied history or its stated coverage
# gives context. Do not discard trailing qualifications or later clauses.
_COVERAGE_CONTEXT = re.compile(
    r"^i(?:'m| am) looking at [\w' -]+ history from (?=\w+ to \w+\b)|"
    r"\bduring the (?:morning|afternoon|evening|day|week|month) covered by (?:these|the) records\b|"
    r"^before (?:i|we) (?:hand|turn|pass) [^,.!?]+, |"
    r"^i(?:'m| am) (?:covering|working) (?:the )?(?:desk|shift) this (?:morning|afternoon|evening)[.,] "
)
# These expressions describe traversing the input or including both sides
# of a boundary. Strip only the idiom, preserving any actual selector.
_INCLUSIVE = re.compile(
    r"\b(?:from start to finish|from (?:both sides|either side) of the (?:alert|event)|"
    r"(?:go|look|walk|read) through (?=(?:all )?(?:the |this |my |every )?(?:full |whole |entire )?"
    r"(?:file|records|export|logins?|sign[ -]?ins?|rows?))|"
    r"regardless of (?:location|device)|including every (?:location|device))\b"
)
_FILE = r"(?:file|export|dataset|attachment|log)"
_WHOLE = (
    rf"(?:(?:the |this )?(?:whole|entire|full) (?:(?:sign[ -]?in|log[ -]?in) )?{_FILE}|"
    r"all (?:the |these )?(?:sign[ -]?ins|log[ -]?ins|records|rows|(?:sign[ -]?in|log[ -]?in) records)|"
    r"every (?:sign[ -]?in|log[ -]?in|record|row)|them all)"
)
_WHOLE_SCOPE = re.compile(rf"\b{_WHOLE}\b")
# Mentioning the whole file in the background is not permission to broaden
# the review. Require a directive whose object is the complete input.
_WHOLE_REQUEST = re.compile(
    r"(?:^|[.!?;]\s*)(?:please )?(?:(?:can|could|would|will) you |we should )?"
    rf"(?:(?:review|read|use|assess|check|look at|(?:go|look|walk) through|"
    rf"base the (?:review|assessment) on) {_WHOLE}|"
    rf"treat (?:the |this )?(?:attached |supplied )?{_FILE} as (?:one|a single) (?:batch|group)|"
    rf"i (?:want|need) an unusual[ -]activity check (?:across|of|on) {_WHOLE})"
    r"(?=$|[,.!?;]| (?:and|for|to assess|to check|in|from|with)\b)"
)
_SINGLE_SCOPE = re.compile(
    r"\b(?:one of|(?:one|single) (?:\w+ )?(?:sign[ -]?in|log[ -]?in|record|row|event|attempt))\b"
)
_SINGLE_IN_FILE = re.compile(
    r"\b(?:this|that|the) (?:(?:one|single) )?(?:sign[ -]?in|log[ -]?in) (?:already )?(?:in|from) "
    r"(?:(?:the|this|my) )?(?:(?:supplied|attached|uploaded|provided|local|redacted) )?(?:file|report|export)\b"
)
_SINGLE_REQUEST = re.compile(
    r"(?:^|[.,?!:]\s*| and )(?:(?:please|just) )?"
    r"(?:check|review|assess|tell me|determine|verify|is|was|did|does)\b"
)
# A leading purpose clause can identify the audience for an assessment.
# Keep all later mentions of a handoff subject to the alternate-goal check.
_HANDOFF_CONTEXT = re.compile(
    r"^(?:for (?:a|the|my|our) (?:shift )?handoff|before (?:i|we) hand (?:this|it) (?:over|off)), *"
)
_OTHER_GOAL = re.compile(
    r"\b(?:instead|without|except|rather than|how (?:do|can|should|to)|"
    r"what (?:is|does|are|should|do)|explain|define|handoff|"
    r"(?:as |for )(?:context|background|reference)|schema|format(?:ting|ted)?|missing fields|duplicates|"
    r"hand (?:it |this )?(?:over|off)|write a rule)\b"
)


def _normalize(text: str) -> str:
    """Decline long input as a whole instead of truncating a possible qualification."""
    return " ".join(text.casefold().replace("’", "'").split()) if len(text) <= 2000 else ""


def _scope_detail(query: str, *, allow_single: bool = False) -> str | None:
    """Describe a missing scope using fixed labels, never the private input."""
    # The reply may be the first turn that names sign-ins. A time limit
    # in the original account question still applies to that review.
    conditions = _ANSWER_CHOICES.sub("", _NO_FILTER.sub("", _ANSWER_SUFFIX.sub("", query)))
    selection = _INCLUSIVE.sub("", _COVERAGE_CONTEXT.sub("", query))
    selection = _SOURCE_REFERENCE.sub("", selection)
    if re.search(r"\blocations?\b", selection):
        return "records for a specific location"
    if re.search(r"\bdevices?\b", selection):
        return "records for a specific device"
    if re.search(r"\bsuccessful\b", selection):
        return "successful sign-ins"
    if re.search(r"\b(?:marked|flagged|rated) (?:as )?(?:high[ -]risk|risky)\b", selection):
        return "records marked as risky"
    if _TIME_SCOPE.search(selection):
        return "a specific time range"
    if (
        _LIMITED_SCOPE.search(_ASSESSMENT_IF.sub("", conditions))
        or _RECORD_SCOPE.search(selection)
        or (not allow_single and _SINGLE_SCOPE.search(query))
        or (_SIGNIN.search(query) and _UNCERTAIN_SCOPE.search(query))
    ):
        return "a specific sign-in or group of records"
    return None


# Keep an instruction separate from observations, even when the operator
# gives a reason in the same sentence. A named concern can supply the goal
# for an immediately following plain review of the sign-ins.
_CLAUSE = re.compile(r"[.,?!:;]+|\b(?:because|although|but|since|while|and)\b|\bas (?=(?:some|the|i|it|they|these)\b)")
_CONCERN = re.compile(r"(?:the|my|our) concern (?:is|was) (?:unusual|suspicious) (?:sign[ -]?ins|logins)")
_PLAIN_REVIEW = re.compile(r"(?:please )?(?:check|review|assess) (?:[\w'-]+ )*(?:sign[ -]?ins|logins)")


def _requests_assessment(query: str, request: re.Pattern[str] = _REQUEST) -> bool:
    """Require an assessment in the requested action, even for one-event replies."""
    named_concern = False
    # A parenthetical about considering the records together belongs to
    # the same question. Other comma-separated observations stay separate.
    query = re.sub(r", (?:taken together|as a group|as a whole),", "", query)
    for part in _CLAUSE.split(query):
        clause = part.strip()
        if not clause:
            continue
        action = request.search(clause)
        if action and (
            _ASSESS.search(clause, action.start())
            or (named_concern and _PLAIN_REVIEW.fullmatch(_SOURCE_REFERENCE.sub("", clause)))
        ):
            return True
        named_concern = bool(_CONCERN.fullmatch(clause))
    return False


def needs_new_request(text: str) -> bool:
    """Do not use an assessment reply to override a refusal or a different task."""
    query = _normalize(text)
    assessment = _ANSWER_SUFFIX.sub("", query)
    if assessment != query and _requests_assessment(assessment) and _SIGNIN.search(assessment):
        query = assessment
    decision = _NO_FILTER.sub("", _UNFAMILIAR_SIGNIN.sub("", query))
    if _SIGNIN.search(query):
        decision = _UNCERTAIN_SCOPE.sub("", decision)
    return bool(not query or _DECLINED.search(decision) or _DIFFERENT_TASK.search(query) or _LIVE_ACTION.search(query))


def asks_for_assessment(text: str) -> bool:
    """A file alone says nothing about the outcome the operator wants."""
    query = _normalize(text)
    return bool(
        not needs_new_request(text)
        and _requests_assessment(query)
        and _SIGNIN.search(query)
        and not _scope_detail(query)
        and not _OTHER_GOAL.search(_HANDOFF_CONTEXT.sub("", query))
    )


def requests_single_signin(text: str) -> bool:
    """Recognize a one-event reply. The caller must validate the actual export size."""
    query = _normalize(text)
    return bool(
        not needs_new_request(text)
        and _SINGLE_IN_FILE.search(query)
        and _requests_assessment(query, _SINGLE_REQUEST)
        and not _scope_detail(query, allow_single=True)
        and not _WHOLE_SCOPE.search(query)
        and not _OTHER_GOAL.search(query)
        and " or " not in _ANSWER_SUFFIX.sub("", query)
    )


def accepts_reply(question: str, reply: str | None) -> bool:
    """A reply may clarify intent, but only explicit scope can broaden a review."""
    if reply is None or needs_new_request(question):
        return False
    original = _normalize(question)
    if not _scope_detail(original):
        return asks_for_assessment(reply)
    # The sign-in subject can carry over from the question. Both the
    # assessment and the affirmative choice of scope must come from the reply.
    answer = _normalize(reply)
    activity_goal = re.search(r"\b(?:unusual|suspicious|abnormal)[ -]activity\b", answer)
    return bool(
        _WHOLE_REQUEST.search(answer)
        and (_SIGNIN.search(answer) or (_SIGNIN.search(original) and activity_goal))
        and not needs_new_request(reply)
        and not _scope_detail(answer)
        and not _OTHER_GOAL.search(answer)
        and _requests_assessment(answer)
    )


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
    detail = _scope_detail(_normalize(args.query)) or _scope_detail(_normalize(args.reply or ""))
    confirm_scope = not clear and detail is not None
    if confirm_scope:
        question = f"Should I assess the entire export for unusual sign-ins, or only {detail}?"
        guidance += " For a narrower review, supply a file containing only the intended records."
        guidance += ' For one record, add --reply "Check whether the single sign-in in the supplied file was unusual."'
        guidance += ' Add --reply "Review all sign-ins for unusual activity." to assess the entire supplied file.'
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
