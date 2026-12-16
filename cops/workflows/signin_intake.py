"""Clarify the single local sign-in assessment before reading supplied evidence."""

import json
import re
from argparse import Namespace
from dataclasses import dataclass

from cops.routing.detection_quality import matches_bundled_review, needs_suite_choice

_SIGNIN = re.compile(r"\b(?:sign(?:ed|ing)?[ -]?ins?|log(?:ged|ging)?[ -]?ins?)\b")
_RECORD = r"(?:sign[ -]?ins?|log[ -]?ins?|records?|rows?|events?|attempts?|entries|entry)"
_FILE = r"(?:file|export|dataset|attachment|log)"
_ACCOUNT = re.compile(r"\b(?:accounts?|user activity)\b")
_ASSESS = re.compile(
    r"\b(?:unusual(?:ly)?|suspicious(?:ly)?|unexpected(?:ly)?|abnormal|anomal(?:y|ies|ous)|odd|risky?|"
    r"concerning|concerned|worried|legitimate|normal|ordinary|routine|strange|questionable|business as usual|"
    r"stands? out|weird|consistent|out[ -]of[ -]pattern|rais(?:e|es|ed) (?:any )?eyebrows|"
    r"out[ -]of[ -](?:the[ -]ordinary|character|place)|"
    r"(?:looks?|seems?|anything|something) off|"
    r"doesn'?t look right|(?:needs?|warrants?|merits?) (?:a )?follow[ -]?up|"
    r"worth following up|should (?:we |i )?follow up on|"
    r"(?:anything|something) (?:the (?:next )?(?:shift|analyst|team)|we|i) should look at|"
    r"(?:worth|deserves?|merits?|warrants?) (?:a )?(?:closer|second) look|"
    r"(?:worth (?:looking|checking) into|(?:ought|need|should|merits?) to look into))\b"
)
# Match a question or instruction at a clause boundary. A statement such as
# "the sign-ins were unusual" contains the same keywords but requests no work.
_REQUEST = re.compile(
    r"(?:^|[.,?!:]\s*)(?:(?:please|first)\s+)?"
    r"(?:check|review|assess|flag|(?:(?:take|have) a )?look at|use (?:the )?(?:whole|entire) (?:file|export)|"
    r"compare|investigate|tell me|let me know|say (?:whether|if)|give me (?:a |your )?(?:view|assessment|read)|determine|verify|"
    r"i(?:'d like| would like| want| need) (?:to (?:know|check|review|assess)|"
    r"an? (?:read|review|assessment|check|unusual[ -]activity check))|"
    rf"give (?:the |this )?(?:(?:whole|entire|full) )?(?:sign[ -]?in|log[ -]?in) {_FILE} a once-over|"
    r"we should (?:look at|review|check)|what(?:'s| is) (?=(?:odd|worth|out of|unusual)\b)|"
    r"what (?=(?:in |would you call out))|"
    r"(?:can|could|would|will) you|is|are|was|were|did|does|do|should)\b"
)
# A terminal qualification can describe the answer to an assessment.
# Remove it only when checking for refusals and competing goals. An earlier
# "not" or "summarize" still blocks both the initial request and a retry.
_ANSWER_SUFFIX = re.compile(r"\s+(?:or not|and summarize (?:the |your )?findings)[.?!]?$")
# A request to cite the findings does not select the input records.
_FINDINGS_SUFFIX = re.compile(
    rf"\b(?:point me to|point out|highlight|call out) any {_RECORD} that "
    r"(?:catch your eye|stands? out|looks? (?:odd|unusual|suspicious))[.?!]?$"
)
# First-person uncertainty about a record is different from a refusal to
# review it. Exempt only the specific context, then check the rest for a veto.
_UNFAMILIAR_SIGNIN = re.compile(
    r"\bi (?:don'?t|do not) recogni[sz]e (?:the|this|that|these|those|my) "
    r"(?:account )?(?:sign[ -]?ins?|log[ -]?ins?)\b"
)
# Genuine uncertainty about what to include is still unresolved even when
# the question elsewhere asks clearly for an unusual-activity assessment.
_UNCERTAIN_SCOPE = re.compile(
    r"\b(?:i|we)(?:'m|'re| am| are)? (?:"
    r"not (?:sure|clear) (?:which|whether|if)|(?:don'?t|do not) know (?:which|whether|if)|"
    r"can'?t decide|unsure|unclear|undecided|torn between|still deciding|"
    r"haven'?t (?:decided|settled|pinned down|picked|determined|chosen|agreed)|"
    r"(?:will|can) decide (?:which|whether))\b"
)
_UNCERTAIN_COUNT = re.compile(rf"({_UNCERTAIN_SCOPE.pattern}) (?:(?:about )?counting|to count)\b")
_DEFERRED_PERMISSION = re.compile(
    r"\b(?:not (?:sure|clear)|(?:don'?t|do not) know|unsure|unclear|undecided|"
    r"haven'?t (?:decided|settled|chosen|agreed)) "
    r"(?:whether|if) (?:i|we) (?:want (?:a review|you to)|give|should (?:ask|authorize))\b"
)
_VERDICT_UNCERTAINTY = re.compile(r"\b(?:i|we) can'?t tell (?:whether|if) (?=[^.!?;]{0,100}?" + _ASSESS.pattern + ")")
# A scope without filters does not decline a review. Leave any other
# negative in the same request intact, including a final "actually, no".
_NO_FILTER = re.compile(r"\bno (?:(?:time|event|record) (?:or (?:time|event|record) )?)?filters?\b")
_DECLINED = re.compile(
    r"\b(?:not|don'?t|never|ignore|avoid|leave .{0,40}unassessed|pause|stop|cancel|decline|hold off|"
    r"wait|disregard|abort|withdraw|never mind|scratch that|changed (?:my|our) mind|no|nope|"
    r"stand down|drop (?:the|this|that) (?:request|review|assessment)|"
    r"leav(?:e|ing) [^.!?;]{0,60}\b(?:alone|untouched|unopened)|"
    r"set(?:ting)? (?:this|that|the) [^.!?;]{0,30}\baside|hypothetic(?:al|ally))\b"
)
_HYPOTHETICAL = re.compile(
    r"(?:^|[.,!?;] *)suppose\b|\b(?:can|could|would) (?:i|we) (?:ask|request) (?:you )?(?:whether|if|for)\b"
)
_DIFFERENT_TASK = re.compile(
    r"\b(?:how many|count(?:ing)?|draft|summarize|list|which hours|what time|"
    r"follow up with|contact|notify|send|e-?mail)\b"
)
_LIVE_ACTION = re.compile(
    r"\b(?:live|disable|block|delete|revoke|(?<!password )(?<!the )reset(?! password\b)|deploy|suspend|unlock)\b"
    r"|\b(?:perform|do|trigger|start|force|schedule|initiate) (?:the |a |an )?(?:account |password |credential )?reset\b"
    r"|\breset (?:the |an? |their |my )?passwords?\b"
)
# A case assesses its entire input. A previous conversation or an unspecified
# slice cannot identify the intended records in this stateless command.
_LIMITED_SCOPE = re.compile(
    r"\b(?:that one|(?:we|you|i) (?:talked about|discussed|mentioned|(?:were|was) (?:talking about|discussing))|"
    r"or|once(?!-over)|when|upon (?:request|approval|permission)|"
    r"(?:earlier|previous|last) (?:chat|conversation)|"
    r"(?:part|portion|subset|section|slice) of|only|focus on|stick to|"
    r"^should (?:i|we) (?:check|review|assess|use|include)|"
    r"maybe|perhaps|if|unless|provided that|subject to|pending (?:approval|permission)|"
    r"sticking to|concentrat(?:e|ing) on|narrow(?:ed|ing)? to|limit(?:ed)? (?:the (?:review|scope) )?to)\b"
)
# In "tell me if these logins seem odd", "if" introduces the question.
# A second "if" may still place a condition on permission to read.
_ASSESSMENT_IF = re.compile(r"\b(?:tell me|know|check|see|determine|verify|assess|say|decide) if\b")
# A choice of assessment outcomes ("normal or suspicious") does not
# introduce a choice of records. Other alternatives need clarification.
_ANSWER_CHOICES = re.compile(
    rf"{_ASSESS.pattern}(?:\s*,? or (?:does|do) (?:the |this |these )?(?:batch|export|records|sign-ins) "
    rf"(?:look|seem) (?:fairly |mostly )?| or ){_ASSESS.pattern}"
)
_REVIEW_CONTEXT = re.compile(
    r", if anything(?=,|[.?!]|$),?|"
    r"\bwhen (?:you|we) compar(?:e|ing) (?:accounts|locations|devices|times|results)"
    r"(?: and (?:accounts|locations|devices|times|results))* across (?:the |this )?(?:export|file|records)\b|"
    r"\bafter you(?:'ve| have) (?:considered|reviewed|read) (?:the )?(?:entire|whole|full) (?:file|export)\b"
)
# An observed login in an open question is the event being discussed.
# Keep this separate from directives conditioned on a later event.
_OBSERVED_EVENT = re.compile(
    r"^(did (?:anything|something) (?:look|seem) (?:off|odd|unusual|suspicious)) "
    r"when (?:the |an? )?(?:employee|user|account owner|they|i) (?:logged|signed) in(?=\?$)"
)
# "All" can quantify a subset. Detect selectors anywhere in the request,
# including after the assessment goal and in a one-record reply. We never
# open the file to infer whether a requested boundary happens to match it.
_TIME_SCOPE = re.compile(
    r"\b(?:before|after|earlier|later|prior to|since|until|till|through|between|within|(?<!add )up to|as of|"
    r"during|around|starting|ending|yesterday|today|tonight|overnight|recent(?:ly)?|"
    r"(?:this|last|past|previous|next) (?:\w+ )?(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?|"
    r"mornings?|afternoons?|evenings?|nights?|weekends?)|"
    r"(?:mon|tues|wednes|thurs|fri|satur|sun)day|\d{1,2} ?[ap]m)\b|"
    r"\d{1,2}:\d{2}|\d{4}[-/]\d{1,2}[-/]\d{1,2}"
)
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
    r"(?:(?:supplied|attached|uploaded|provided|local|redacted|entire|whole|full|sign[ -]in|login) ){0,2}"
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
    r"\b(?:from start to finish|from (?:both sides|either side) of the (?:alert|event|reset)|"
    r"(?:go|look|walk|read|scan) through (?=(?:all )?(?:the |this |my |every )?(?:full |whole |entire )?"
    rf"(?:(?:sign[ -]?in |log[ -]?in )?{_FILE}|{_RECORD}|the lot|all of (?:it|them))\b)|"
    r"regardless of (?:location|device)|including every (?:location|device))\b"
)
_WHOLE_INPUT = (
    rf"(?:(?:the |this )?(?:whole|entire|full|complete) (?:(?:sign[ -]?in|log[ -]?in) )?{_FILE}|"
    r"all (?:the |these )?(?:sign[ -]?ins|log[ -]?ins|records|rows|(?:sign[ -]?in|log[ -]?in) records)|"
    r"every (?:sign[ -]?in|log[ -]?in|record|row))"
)
_WHOLE = rf"(?:{_WHOLE_INPUT}|them all|all of it|everything in (?:the |this )?{_FILE})"
_WHOLE_SCOPE = re.compile(rf"\b{_WHOLE}\b")
# Mentioning the whole file in the background is not permission to broaden
# the review. Require a directive whose object is the complete input.
_WHOLE_REQUEST = re.compile(
    r"(?:^|[.!?;]\s*)(?:yes,? )?(?:please )?(?:go ahead and )?"
    r"(?:(?:can|could|would|will) you |we should |let's |i(?:'d like| would like| want| need) you to )?"
    rf"(?:(?P<review>(?:review|assess|check|look at|(?:go|look|walk) through|"
    rf"base the (?:review|assessment) on) {_WHOLE}|"
    rf"look for (?:anything|something) {_ASSESS.pattern} (?:across|in) {_WHOLE}|"
    rf"i(?:'d like| would like| want| need) (?:an assessment|an unusual[ -]activity check) (?:across|of|on) {_WHOLE})|"
    rf"(?:read|use) {_WHOLE}|"
    rf"treat (?:the |this )?(?:attached |supplied )?{_FILE} as (?:one|a single) (?:batch|group))\b"
)
# Allow attached scope context only when it describes the complete input.
# Each inclusion must be self-contained. A following filter or new goal
# cannot be consumed as part of the inclusion.
_REPLY_INCLUSION = re.compile(
    r"(?:successful (?:attempts|sign-ins) and failures alike|"
    rf"with {_NO_FILTER.pattern}|"
    r"(?:(?:and )?includ(?:e|ing)|cover) (?:the )?(?:"
    r"(?:records |sign-ins )?from both sides of the (?:reset|alert|event)|"
    r"both (?:groups|systems|sources|sides of the (?:reset|alert|event))|"
    rf"(?:shared )?(?:kiosk|workstation) {_RECORD}|"
    r"(?:scheduled|automated) jobs and (?:the )?people|"
    r"accounts outside (?:the |this )?(?:handoff|alert)|(?:mfa|verification) (?:prompts|challenges)|"
    rf"(?:[\w'-]+ ){{0,3}}(?:activity|{_RECORD}) and the rest of the (?:day|file|export))|"
    r"regardless of (?:location|device))"
)
_REPLY_GOAL = re.compile(
    rf"(?:for (?:unusual|suspicious|abnormal)[ -](?:activity|sign[ -]?ins|logins)|"
    rf"for (?:anything|something) {_ASSESS.pattern}|"
    rf"(?:and )?(?:flag|note) (?:(?:anything|something) {_ASSESS.pattern}"
    rf"|{_ASSESS.pattern} (?:sign[ -]?in activity|sign[ -]?ins|login activity|logins))|"
    rf"(?:and )?(?:(?:let me know|tell me|check|see|say) (?:if|whether) |do )"
    rf"(?:any(?: of (?:them|the sign-ins|the logins))?|they|(?:any |the |these )?(?:sign[ -]?ins|logins)) "
    rf"(?:(?:look|seem|are) )?{_ASSESS.pattern})"
)
_REPLY_DETAIL = re.compile(r"[,.!?;]+| (?=and includ(?:e|ing)\b)|(?<!\band) (?=includ(?:e|ing)\b)")
# Scope answers can omit the goal if the first question already establishes
# it. These forms choose the supplied evidence and consume the entire reply.
# Dimensional choices are valid only when that dimension was the open issue.
_REPLY_FILE = (
    rf"(?:the |this )?(?:(?:original|supplied|attached|provided|sign[ -]?in|log[ -]?in) )?{_FILE}"
    r"(?: i (?:already |just )?(?:sent|shared|supplied|provided|attached|gave you))?"
)
_SCOPE_ANSWER = r"(?:yes[, ]+)?(?:please )?"
_SCOPE_ACTION = r"(?:let's |go ahead and )?(?:go with|use|do|cover|include|review|assess|check|look at) "
_SCOPE_UNCERTAINTY = re.compile(rf"{_UNCERTAIN_SCOPE.pattern}(?: (?:whether|if))?\b")
_CONDITIONAL_REVIEW = re.compile(
    r"\b(?:if|unless|provided that|subject to|pending|once(?!-over)|when|whenever|after (?:i|we|you))\b"
)
_ALL_KINDS = r"all (?:(?:sign[ -]?in|log[ -]?in) )?(?:kinds|types) are in scope"
_WHOLE_SELECTION = re.compile(
    rf"{_SCOPE_ANSWER}(?:{_ALL_KINDS}[.;] )?"
    rf"(?:{_SCOPE_ACTION}(?:{_WHOLE_INPUT}(?: (?:in|from) {_REPLY_FILE})?|{_REPLY_FILE} in full)|"
    rf"(?:all (?:the |these )?{_RECORD}|every {_RECORD}) (?:in|from) {_REPLY_FILE})"
)
_TIME_SELECTION = re.compile(
    rf"{_SCOPE_ANSWER}{_SCOPE_ACTION}(?:all (?:the )?dates|"
    rf"(?:the )?(?:full|whole|entire|complete) (?:period|time range|(?:time )?span)) (?:in|from) {_REPLY_FILE}"
)
_ACCOUNT_SELECTION = re.compile(
    rf"{_SCOPE_ANSWER}(?:{_SCOPE_ACTION}(?:all (?:the )?accounts|every account) (?:in|from) {_REPLY_FILE}|"
    rf"(?:everyone|everybody) in {_REPLY_FILE} is in scope)"
)
_SCOPE_INCLUSION = re.compile(
    rf"(?:[,.] | and | )(?:(?:includ(?:e|ing) )?(?:successes and failures|failures and successes)|"
    rf"includ(?:e|ing) (?:the )?(?:(?:daytime|nighttime|overnight) {_RECORD}|"
    rf"{_RECORD} that (?:weren't|were not) (?:marked|flagged))|"
    r"regardless of (?:location|device|where (?:it|they) came from))$"
)
_TWO_SOURCES = re.compile(r"\b(?:both|two) (?:systems|sources)\b")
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
# Statements may explain the export or how it was gathered. Strip only
# descriptive clauses when an explicit full-file request follows them.
_HANDOFF_CONTEXT = re.compile(
    r"^(?:for (?:a|the|my|our) (?:shift )?handoff|before (?:i|we) hand (?:this|it) (?:over|off)), *"
    r"|(?:^|(?<=[.!?]) )(?:(?:i'm|we're) handing (?:over|off) (?:this|the) (?:sign[ -]in |login )?file|"
    r"one account was singled out in the handoff)(?=[.,!?])"
)
_OTHER_GOAL = re.compile(
    r"\b(?:instead|without|except|rather than|how (?:do|can|should|to)|"
    r"what (?:is(?! (?:worth|odd|unusual|out of)\b)|does|are|should|do)|explain|define|handoff|"
    r"(?:as |for )(?:context|background|reference)|schema|format(?:ting|ted)?|missing fields|duplicates|"
    r"hand (?:it |this )?(?:over|off)|write a rule)\b"
)
_CLAUSE = re.compile(r"[.,?!:;]+|\b(?:because|although|but|since|while|and)\b|\bas (?=(?:some|the|i|it|they|these)\b)")
_SENTENCE = re.compile(r"(?<=[.!?;]) +")
_CONCERN = re.compile(
    r"(?:the|my|our) concern (?:is|was) (?:unusual|suspicious) (?:sign[ -]?ins|logins)|"
    r"something (?:looks?|seems?) off with [^;]*" + _SIGNIN.pattern + "|" + _VERDICT_UNCERTAINTY.pattern + r"[^.!?;]+"
)
_PLAIN_REVIEW = re.compile(
    r"(?:please )?(?:(?:can|could|would) you )?(?:take a look|"
    r"(?:look at|check|review|assess) (?:(?:the lot|all of it)|(?:[\w'-]+ )*(?:sign[ -]?ins|logins)))"
)
_EVIDENCE_QUESTION = re.compile(
    r"^(?:any|anything|what),? (?:[^.;!?]{0,60} )?(?:worth|unusual|odd|weird|out of|"
    r"we (?:ought|need|should) to)\b"
)
_NOUN_CONTEXT = re.compile(
    r"(?:a|one|the|my|our) [\w' -]{1,48} (?:saw|noticed|observed|reported) "
    r"(?:a|an|one|the) (?:unfamiliar|unknown|unexpected) device[.]"
)
_DIRECT_TOPICS = (
    (r"\blocations?\b", "records for a specific location"),
    (r"\b(?:kiosks?|shared workstations?)\b", "sign-ins from shared devices such as kiosks"),
    (r"\bdevices?\b", "sign-ins from particular devices"),
    (rf"\b(?:failed|failure) {_RECORD}\b", "failed sign-ins"),
    (r"\bsuccessful\b", "successful sign-ins"),
    (rf"\b{_RECORD} (?:already )?(?:marked|flagged) for follow[ -]?up\b", "sign-ins marked for follow-up"),
    (r"\bbrowser (?:logins|sign[ -]?ins)\b", "browser sign-ins"),
    (r"\bremote (?:logins|sign[ -]?ins)\b", "remote sign-ins"),
    (r"\b(?:marked|flagged|rated) (?:as )?(?:high[ -]risk|risky)\b", "records marked as risky"),
)
_ADMIN_SCOPE = re.compile(rf"\b(?:admin(?:istrative)?|privileged) (?:accounts|{_RECORD})\b")
_ACCOUNT_SCOPE = re.compile(r"\b(?:which|one|specific|other|all) accounts?\b|\baccount was singled out\b")
_SCOPE_TOPICS = (
    (r"\b(?:scheduled|automated) jobs?\b", "human or automated sign-ins"),
    (
        r"\b(?:verification (?:prompts?|requests?|challenges?)|prompted verification)\b",
        "sign-ins involving verification prompts",
    ),
    (r"\b(?:both|specific|each|two|which) systems\b", "sign-ins from a specific system"),
    (
        r"\b(?:branch(?: office)?|on[ -]site)[^.!?;]{0,55}\bremote\b",
        "on-site or remote sign-ins for a particular group",
    ),
    (r"\b(?:which|specific) (?:group|cohort)s?\b", "sign-ins for a particular group"),
)
_TIME_WINDOW = re.compile(
    r"\b(?:last|past|previous) (?:(?:one|two|three|four|five|six|seven|eight|nine|ten|\d{1,2}) )?"
    r"(?:minutes?|hours?|days?|weeks?|months?)\b"
)
_TIME_RELATIVE = re.compile(r"\b(?P<boundary>day of|around) the (?P<event>alert|incident|event)\b")
_CHOOSE_BETWEEN = re.compile(
    r"\b(?:choos(?:e|ing)|pick(?:ed|ing)?|torn|undecided|decid(?:e|ing)|settled|"
    r"scope is (?:still )?open) between\b"
)


@dataclass(frozen=True)
class _Scope:
    label: str
    dimension_answer: re.Pattern[str] | None = None


def _normalize(text: str) -> str:
    """Decline long input as a whole instead of truncating a possible qualification."""
    return " ".join(text.casefold().replace("’", "'").split()) if len(text) <= 2000 else ""


def _requests_assessment(query: str, request: re.Pattern[str] = _REQUEST) -> bool:
    """Require an assessment in a question or instruction, or an immediately preceding concern."""
    named_concern = False
    query = re.sub(r", (?:taken together|as a group|as a whole),", "", _REVIEW_CONTEXT.sub("", query))
    for sentence in _SENTENCE.split(query):
        for part in _CLAUSE.split(sentence):
            clause = part.strip()
            if not clause:
                continue
            if request.search(clause) and _ASSESS.search(clause):
                return True
            if request is _REQUEST:
                if sentence.endswith("?") and _EVIDENCE_QUESTION.match(clause) and _ASSESS.search(clause):
                    return True
                if named_concern and _PLAIN_REVIEW.fullmatch(_SOURCE_REFERENCE.sub("", clause)):
                    return True
            named_concern = bool(_CONCERN.search(clause))
    return False


def _time_detail(selection: str, unresolved: bool) -> str | None:
    """Describe known windows using only bounded vocabulary from the question."""
    if unresolved and re.search(r"\bbefore and after (?:a|the) (?:password )?reset\b", selection):
        return "sign-ins from one side of the password reset"
    if re.search(r"\bovernight\b", selection):
        return "sign-ins from the overnight period"
    if window := _TIME_WINDOW.search(selection):
        return f"sign-ins in the {window[0]}"
    if relative := _TIME_RELATIVE.search(selection):
        preposition = "on the " if relative["boundary"] == "day of" else ""
        return f"sign-ins {preposition}{relative['boundary']} the {relative['event']}"
    if _TIME_SCOPE.search(_CHOOSE_BETWEEN.sub("", selection)) or (
        unresolved and re.search(r"\b(?:period|stretch|cutoff|time range)\b", selection)
    ):
        return "a specific time range"
    return None


def _scope_detail(query: str, *, allow_single: bool = False) -> _Scope | None:
    """Describe an unresolved boundary and identify unambiguous scope answers."""
    conditions = _REVIEW_CONTEXT.sub("", _NO_FILTER.sub("", _ANSWER_SUFFIX.sub("", query)))
    conditions = _ANSWER_CHOICES.sub("", _VERDICT_UNCERTAINTY.sub("", conditions))
    conditions = _OBSERVED_EVENT.sub(r"\1", conditions)
    selection = _REVIEW_CONTEXT.sub("", _FINDINGS_SUFFIX.sub("", query))
    selection = _INCLUSIVE.sub("", _COVERAGE_CONTEXT.sub("", selection))
    selection = _SOURCE_REFERENCE.sub("", selection)
    if _WHOLE_SCOPE.search(query):
        selection = " ".join(part for part in _SENTENCE.split(selection) if not _NOUN_CONTEXT.fullmatch(part))
    # Category words give specificity to a question when scope is uncertain.
    # Direct device, location and result selectors need no uncertainty cue.
    record_selector = bool(_RECORD_SCOPE.search(selection) or (not allow_single and _SINGLE_SCOPE.search(query)))
    unresolved = bool(
        record_selector
        or _LIMITED_SCOPE.search(_ASSESSMENT_IF.sub("", conditions))
        or _UNCERTAIN_SCOPE.search(query)
        or _CHOOSE_BETWEEN.search(selection)
    )
    cohort = next((label for pattern, label in _SCOPE_TOPICS if re.search(pattern, selection)), None)
    # Render the earliest explicit subset. For a paired cohort, retain both
    # sides from the question instead of displaying just the latter one.
    if direct := min(
        ((match.start(), label) for pattern, label in _DIRECT_TOPICS if (match := re.search(pattern, selection))),
        default=None,
    ):
        label = direct[1]
        if label == "remote sign-ins" and cohort and "remote" in cohort:
            label = cohort
        return _Scope(label)
    time = _time_detail(selection, unresolved)
    if _ADMIN_SCOPE.search(selection) or (unresolved and _ACCOUNT_SCOPE.search(selection)):
        label = (
            "sign-ins for administrative accounts"
            if _ADMIN_SCOPE.search(selection)
            else "sign-ins for a particular account"
        )
        dimension = _ACCOUNT_SELECTION if not (time or cohort or record_selector) else None
        return _Scope(label, dimension)
    if time:
        dimension = _TIME_SELECTION if not (cohort or record_selector) else None
        return _Scope(time, dimension)
    if unresolved:
        return _Scope(cohort or "a specific sign-in or group of records")
    # A timing restriction still matters when it contains a choice idiom.
    if _TIME_SCOPE.search(selection):
        return _Scope("a specific time range")
    return None


def _blocked(query: str, assessment: bool) -> bool:
    """A refusal, hypothetical or competing directive prevents this workflow."""
    decision = _ANSWER_SUFFIX.sub("", query) if assessment else query
    decision = _NO_FILTER.sub("", _UNFAMILIAR_SIGNIN.sub("", decision))
    if _DEFERRED_PERMISSION.search(decision):
        return True
    # Mentioning a count while describing an undecided scope does not
    # request a count. Leave a separate instruction to count intact.
    decision = _UNCERTAIN_COUNT.sub(r"\1", decision)
    decision = _UNCERTAIN_SCOPE.sub("", _VERDICT_UNCERTAINTY.sub("", decision))
    return bool(
        not query
        or _DECLINED.search(decision)
        or _DIFFERENT_TASK.search(decision)
        or _LIVE_ACTION.search(query)
        or _HYPOTHETICAL.search(query)
    )


@dataclass(frozen=True)
class _Request:
    query: str
    assessment: bool
    signin: bool
    blocked: bool
    scope: _Scope | None
    other_goal: bool


def _interpret(text: str, *, allow_single: bool = False) -> _Request:
    query = _normalize(text)
    assessment = _requests_assessment(query, _SINGLE_REQUEST if allow_single else _REQUEST)
    signin = bool(_SIGNIN.search(query))
    context = _HANDOFF_CONTEXT.sub("", _REVIEW_CONTEXT.sub("", query))
    return _Request(
        query,
        assessment,
        signin,
        _blocked(query, assessment and signin),
        _scope_detail(_HANDOFF_CONTEXT.sub("", query), allow_single=allow_single),
        bool(_OTHER_GOAL.search(context)),
    )


def needs_new_request(text: str) -> bool:
    """Do not use an assessment reply to override a refusal or a different task."""
    return _interpret(text).blocked


def asks_for_assessment(text: str) -> bool:
    """A file alone says nothing about the outcome the operator wants."""
    request = _interpret(text)
    return bool(request.assessment and request.signin and not (request.blocked or request.scope or request.other_goal))


def requests_single_signin(text: str) -> bool:
    """Recognize a one-event reply. The caller must validate the actual export size."""
    request = _interpret(text, allow_single=True)
    return bool(
        request.assessment
        and _SINGLE_IN_FILE.search(request.query)
        and not (request.blocked or request.scope or request.other_goal)
        and not _WHOLE_SCOPE.search(request.query)
        and " or " not in _ANSWER_SUFFIX.sub("", request.query)
    )


def _reply_goal(original: _Request, answer: _Request, directive: re.Match[str]) -> bool:
    """Verify that any text around a whole-file command preserves its meaning."""
    prefix = answer.query[: directive.start()]
    tail = answer.query[directive.end() :].strip()
    tail = _SOURCE_REFERENCE.sub("", tail, count=1) if _SOURCE_REFERENCE.match(tail) else tail
    if _TWO_SOURCES.search(original.query):
        tail = re.sub(r"^from both (?:systems|sources)\b", "", tail)
    assesses = bool(_ASSESS.search(directive[0]))
    for part in _REPLY_DETAIL.split(prefix + "." + tail):
        clause = re.sub(r"(?:^please | please$)", "", part.strip()).strip()
        if clause in {"", "yes", "please"}:
            continue
        if _REPLY_INCLUSION.fullmatch(clause) and not _LIMITED_SCOPE.search(_NO_FILTER.sub("", clause)):
            continue
        if not _REPLY_GOAL.fullmatch(clause):
            return False
        assesses = True
    # A request to read or use the file alone does not authorize an assessment.
    return assesses or bool(directive["review"] and original.assessment and original.signin)


def _chooses_scope(original: _Request, reply: str) -> bool:
    """Carry the original assessment forward after an explicit scope choice."""
    if original.scope is None or not original.assessment or not original.signin or original.other_goal:
        return False
    # Strip just the allowed inclusion clause, never conditions or other tasks.
    # A question mark would turn the choice back into a question.
    choice = _SCOPE_INCLUSION.sub("", reply.removesuffix(".").removesuffix("!"))
    conditions = _SCOPE_UNCERTAINTY.sub("", _ASSESSMENT_IF.sub("", original.query))
    if _blocked(choice, assessment=True) or _CONDITIONAL_REVIEW.search(conditions):
        return False
    if _WHOLE_SELECTION.fullmatch(choice):
        return True
    dimension = original.scope.dimension_answer
    return bool(dimension and dimension.fullmatch(choice))


def accepts_reply(question: str, reply: str | None) -> bool:
    """A reply may clarify intent, but only explicit scope can broaden a review."""
    original = _interpret(question)
    if reply is None or original.blocked:
        return False
    if not original.scope:
        return asks_for_assessment(reply)
    answer = _interpret(reply)
    if _chooses_scope(original, answer.query):
        return True
    directive = _WHOLE_REQUEST.search(answer.query)
    if directive is None or answer.blocked:
        return False
    if not (answer.signin or original.signin) or _scope_detail(directive[0]):
        return False
    return _reply_goal(original, answer, directive)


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
    detail = _interpret(args.query).scope or _interpret(args.reply or "").scope
    confirm_scope = not clear and detail is not None
    if confirm_scope:
        question = f"Should I assess the entire export for unusual sign-ins, or only {detail.label}?"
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
