"""Clarify the single local sign-in assessment before reading supplied evidence."""

import json
import re
from argparse import Namespace
from dataclasses import dataclass

from cops.routing.detection_quality import matches_bundled_review, needs_suite_choice

_SIGNIN = re.compile(r"\b(?:sign(?:ed|ing)?[ -]?ins?|log(?:ged|ging)?[ -]?ins?)\b")
_RECORD = r"(?:sign[ -]?ins?|log[ -]?ins?|records?|rows?|events?|attempts?|entries|entry|evidence)"
_FILE = r"(?:file|export|dataset|attachment|log)"
_ACCOUNT = re.compile(r"\b(?:accounts?|user activity)\b")
_REVIEW_VERB = (
    r"(?:check|review|assess|flag|(?:take a (?:look|pass) |have a look |look )(?:over|across|at|through)|"
    r"(?:go|walk|scan|read) through|compare|investigate|determine|verify|consider|evaluate|"
    r"(?:tell me|let me know|say|see) (?:whether|if|what)|give me (?:a |your )?(?:view|assessment|read)|"
    r"(?:help me )?(?:spot|find|look for|point out|call out|highlight)|use)"
)
_REVIEW_NOUN = r"(?:read|review|assessment|check|(?:(?:closer|second) )?look|unusual[ -]activity check)"
_ASSESS = re.compile(
    r"\b(?:unusual(?:ly)?|suspicious(?:ly)?|unexpected(?:ly)?|abnormal|anomal(?:y|ies|ous)|odd|risky?|"
    r"concerning|concerned|worried|legitimate|normal|ordinary|routine|strange|questionable|business as usual|"
    r"(?:stands?|jumps?|sticks?) out|weird|consistent|dodgy|out[ -]of[ -]pattern|rais(?:e|es|ed) (?:any )?eyebrows|"
    r"out[ -]of[ -](?:the[ -]ordinary|character|place)|"
    r"(?:looks?|seems?|anything|something) off|"
    r"(?:doesn'?t|does not) (?:look right|fit(?: in| the rest)?)|(?:needs?|warrants?|merits?) (?:a )?follow[ -]?up|"
    r"worth following up|should (?:we |i )?follow up on|"
    r"(?:anything|something) (?:the (?:next )?(?:shift|analyst|team)|we|i) should look at|"
    r"(?:worth|deserves?|merits?|warrants?|(?:should |make you )?take) (?:a )?(?:closer|second) look|"
    r"(?:should )?give (?:us|me|you|the (?:analyst|team)) pause|"
    r"(?:worth (?:looking|checking) into|(?:ought|need|should|merits?) to look into))\b"
)
# Match a question or instruction at a clause boundary. A statement such as
# "the sign-ins were unusual" contains the same keywords but requests no work.
_OPERATOR_INTENT = (
    r"(?:i|we)(?:'d (?:like|appreciate)| would like| want| need| could use| would appreciate|"
    r"(?:'m| am|'re| are) (?:trying|looking))"
)
_VOICE = r"(?:(?:can|could|would|will) you |we should |let's |go ahead and )"
_REQUEST = re.compile(
    rf"^(?:please |first )?(?:{_VOICE}?{_REVIEW_VERB}|take a look|give|"
    rf"{_OPERATOR_INTENT} (?:you to|to|an? {_REVIEW_NOUN}|for)|"
    r"(?:can|could|would|will) you|what(?:'s| is) (?=(?:odd|worth|out of|unusual)\b)|"
    r"what (?=(?:in |would you call out|jumps? out|stands? out|sticks? out|looks?))|"
    r"is|are|was|were|did|does|do|should|would)\b"
)
_QUOTED = re.compile(r'"[^"]*"|“[^”]*”|(?<!\w)\x27[^\x27]+\x27(?!\w)|\x60[^\x60]*\x60')
_NON_ACTIVITY = (
    r"(?:billing|purchases?|expenses?|invoices?|invoice[ -]?activity|account settings|"
    r"configuration|schema|formats?|formatting|file sizes?|field names?)"
)
_OTHER_VERDICT = re.compile(
    rf"{_ASSESS.pattern} {_NON_ACTIVITY}\b|"
    rf"\b{_NON_ACTIVITY} (?:looks?|seems?|is|are|was|were) {_ASSESS.pattern}"
)
_ASSESSMENT_TARGET = re.compile(
    r"\bfor (?:unusual|suspicious|abnormal|odd|strange|unexpected|concerning|questionable|risky)"
    r" (?P<target>[\w-]+)"
)
_ACTIVITY_TERMS = re.compile(
    rf"(?:{_RECORD}|activit(?:y|ies)|behaviou?r|attempts?|patterns?|signals?|observations?|"
    r"access|authentication|things?|sessions?|use|changes?|results?|sign|log)"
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
    r"not (?:sure|clear) (?:which|whether|if)|(?:don'?t|do not) (?:yet )?know (?:which|whether|if)|"
    r"can'?t decide|unsure|unclear|undecided|torn between|still deciding|"
    r"haven'?t (?:decided|settled|pinned down|picked|determined|chosen|agreed|worked out|said)|"
    r"haven'?t made up (?:my|our) mind|(?:will|can) decide (?:which|whether)|"
    r"(?:are )?weighing)\b"
)
_UNCERTAIN_COUNT = re.compile(rf"({_UNCERTAIN_SCOPE.pattern}) (?:(?:about )?counting|to count)\b")
_DEFERRED_PERMISSION = re.compile(
    rf"{_UNCERTAIN_SCOPE.pattern}(?: (?:whether|if))? (?:i|we) "
    r"(?:want (?:a review|you to)|give (?:my|our|you) permission|should (?:ask|authorize))\b"
)
_SCOPED_PERMISSION = re.compile(
    r"\b(?:only|alone|which (?:entries|records|attempts|accounts))\b[^.!?;]*"
    r"\bor (?:include|use|review|check|look)\b"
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
    r"follow up with|contact|notify|send|e-?mail(?! (?:app|application)\b))\b"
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
    r"sticking to|concentrat(?:e|ing) on|narrow(?:ed|ing)? to|limit(?:ed)? (?:the (?:review|scope) )?to|"
    r"(?:scope|window|cutoff|range|boundary) (?:is|remains) (?:still )?(?:open|unclear|up in the air))\b"
)
# In "tell me if these logins seem odd", "if" introduces the question.
# A second "if" may still place a condition on permission to read.
_ASSESSMENT_IF = re.compile(r"\b(?:tell me|let me know|know|check|see|determine|verify|assess|say|decide) if\b")
# A choice of assessment outcomes ("normal or suspicious") does not
# introduce a choice of records. Other alternatives need clarification.
_ANSWER_CHOICES = re.compile(
    rf"{_ASSESS.pattern}(?:\s*,? or (?:does|do) (?:the |this |these )?(?:batch|export|records|sign-ins) "
    rf"(?:look|seem) (?:fairly |mostly )?| or ){_ASSESS.pattern}"
)
_REVIEW_CONTEXT = re.compile(
    r", if anything(?=,|[.?!]|$),?|"
    r"(?<=\brequest) from (?:my|our|the) team\b|"
    r"\bwhen (?:you|we) compar(?:e|ing) (?:accounts|locations|devices|times|results)"
    r"(?: and (?:accounts|locations|devices|times|results))* across (?:the |this )?(?:export|file|records)\b|"
    r"\bwhen you (?:check|review|assess)(?=[.!?]|$)|"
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
    r"(?:work|business|office) hours|weekends?|weekdays?|halfway|(?:latest|earliest) (?:day|week)|"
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
    rf"{_RECORD} (?:with|without|on|by|at|in|that|which|involving|related to|(?:#|number )?\d+)|"
    r"(?:of|for) (?:one|a particular|a specific|the selected) (?:account|app|group|user|device)|"
    r"(?:sign[ -]?ins?|logins?) for (?:a|one|my|our|specific|selected|only the) (?:account|app|group|user|device)|"
    rf"{_RECORD} for the [\w'-]+ (?:app|application|group|team|user|device))\b"
)
# Distinguish "from this file" from "from London". Removing just the
# source reference leaves any following condition attached to the record.
_EVIDENCE_FILE = (
    rf"(?:(?:the|this|that|my|our) )?(?:(?:same|original|supplied|attached|uploaded|provided|local|"
    rf"redacted|entire|whole|full|complete|sign[ -]?in|log[ -]?in) ){{0,3}}(?:{_FILE}|report)"
)
_SOURCE_REFERENCE = re.compile(
    rf"(?:^| )(?:in|from) (?:{_EVIDENCE_FILE}|(?:(?:the|these|my|our) )?(?:records|evidence|it))\b"
)
# A leading description of the supplied history or its stated coverage
# gives context. Do not discard trailing qualifications or later clauses.
_COVERAGE_CONTEXT = re.compile(
    r"^i(?:'m| am) looking at [\w' -]+ history from (?=\w+ to \w+\b)|"
    r"\bduring the (?:morning|afternoon|evening|day|week|month) covered by (?:these|the) records\b|"
    r"^before (?:i|we) (?:finish|complete) (?:my|our|the) notes, |"
    r"^before (?:i|we) (?:hand|turn|pass) [^,.!?]+, |"
    r"^i(?:'m| am) (?:covering|working) (?:the )?(?:desk|shift) this (?:morning|afternoon|evening)[.,] "
)
# These expressions describe traversing the input or including both sides
# of a boundary. Strip only the idiom, preserving any actual selector.
_INCLUSIVE = re.compile(
    r"\b(?:from start to finish|from (?:both sides|either side) of the (?:alert|event|reset)|"
    r"(?:go|look|walk|read|scan) through (?=(?:all )?(?:the |this |my |every )?(?:full |whole |entire |complete )?"
    rf"(?:(?:sign[ -]?in |log[ -]?in )?(?:{_FILE}|history|records?)|{_RECORD}|the lot|all of (?:it|them))\b)|"
    rf"regardless of (?:location|device)|including every (?:location|device)|"
    rf"covering every account and (?:day|date) in {_EVIDENCE_FILE})\b"
)
_DETERMINER = r"(?:the |this |that |my |our )?"
_COMPLETE = r"(?:whole|entire|full|complete)"
_SUPPLIED_BY_USER = (
    r"(?: (?:i|we) (?:already |just )?(?:sent|shared|supplied|provided|attached|gave you)|"
    r" that(?:'s| is) (?:here|attached|supplied))?"
)
_SIGNIN_HISTORY = r"(?:(?:sign[ -]?in|log[ -]?in) )?(?:history|log|data)"
_RECORD_UNIT = rf"(?:(?:sign[ -]?in|log[ -]?in) )?{_RECORD}"
_ALL_RECORDS = rf"(?:all (?:of )?{_DETERMINER}{_RECORD_UNIT}|every {_RECORD_UNIT})"
_ALL_EVIDENCE = (
    rf"(?:{_ALL_RECORDS}|everything|{_DETERMINER}{_COMPLETE} "
    rf"(?:(?:(?:original|supplied|attached|provided|sign[ -]?in|log[ -]?in) ){{0,2}}{_FILE}|"
    rf"{_SIGNIN_HISTORY}|set(?: of (?:{_RECORD}|sign[ -]?in records|log[ -]?in records))?))"
)
_EVIDENCE_SOURCE = rf"(?:in|from) {_EVIDENCE_FILE}{_SUPPLIED_BY_USER}"
_BOUND_INPUT = rf"(?:{_ALL_RECORDS}|everything|{_DETERMINER}{_COMPLETE} set)"
_BOUND_FILE = rf"{_EVIDENCE_FILE}{_SUPPLIED_BY_USER}"
_ENTIRETY = r"(?:,? in (?:full|its entirety)| from (?:start|beginning) to (?:finish|end))"
_WHOLE_INPUT = rf"(?:{_ALL_EVIDENCE}(?: {_EVIDENCE_SOURCE})?{_SUPPLIED_BY_USER}|{_BOUND_FILE}{_ENTIRETY})"
_WHOLE = rf"(?:{_WHOLE_INPUT}|them all|all of it)"
_WHOLE_SCOPE = re.compile(rf"\b{_WHOLE}\b")
# Scope is a complete object plus an action or a reference to the supplied
# source. A bare "yes" cannot resolve a question offering multiple choices.
_SCOPE_ANSWER = r"(?:(?:yes[, ]+)?(?:please )?|for the scope, (?:please )?)"
_SCOPE_ACTION = (
    rf"(?:(?:{_VOICE}|{_OPERATOR_INTENT} (?:you )?to )?"
    rf"(?:go with|go ahead with|do|cover|include|work through|{_REVIEW_VERB}|read)|"
    r"(?:i|we) mean|run the (?:check|review|assessment) (?:across|on|over)|"
    r"base the (?:review|assessment) on)"
)
_SCOPE_ASSESSMENT = (
    rf"(?:{_VOICE}?look for (?:anything|something) {_ASSESS.pattern} (?:across|in)|"
    rf"{_OPERATOR_INTENT} an? {_REVIEW_NOUN} (?:across|of|on))"
)
_SCOPE_DIRECTIVE = re.compile(
    rf"{_SCOPE_ANSWER}(?:(?:{_SCOPE_ACTION}|{_SCOPE_ASSESSMENT}) {_WHOLE}|"
    rf"{_BOUND_INPUT} {_EVIDENCE_SOURCE}|"
    rf"treat {_EVIDENCE_FILE} as (?:one|a single) (?:batch|group)|"
    rf"start at the beginning and (?:go|work) (?:through )?to the end of {_BOUND_FILE})\b"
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
    r"regardless of (?:location|device|where (?:it|they) came from)|"
    r"whatever the (?:result|outcome)|(?:successes and failures|failures and successes)|"
    r"across all (?:apps|applications)|(?:all|every) (?:the )?accounts?(?: in it)?|"
    r"(?:can you |you can )?review all (?:the )?accounts in it|"
    r"even (?:sign[ -]?ins?|logins?|entries) that (?:aren't|are not) from mobile)"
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
_WIDEN_SCOPE = re.compile(
    r"(?:(?:don't|do not) limit (?:it|the (?:review|scope)) to (?P<limit>[\w -]{1,50})|"
    r"(?:let's )?(?:drop|remove|skip) (?:the |that )?(?P<filter>[\w -]{1,30}) filter)"
)
_REPLY_RELATION = re.compile(r"for (?:the |this )?(?:check|review|assessment)\b")
_REPLY_DETAIL = re.compile(r"[,.!?;]+| (?=and includ(?:e|ing)\b)|(?<!\band) (?=includ(?:e|ing)\b)")
# Scope answers can omit the goal if the first question already establishes
# it. These forms choose the supplied evidence and consume the entire reply.
# Dimensional choices are valid only when that dimension was the open issue.
_SCOPE_UNCERTAINTY = re.compile(rf"{_UNCERTAIN_SCOPE.pattern}(?: (?:whether|if))?\b")
_CONDITIONAL_REVIEW = re.compile(
    r"\b(?:if|unless|provided that|subject to|pending|once(?!-over)|when|whenever|after (?:i|we|you))\b"
)
_ALL_KINDS = r"all (?:(?:sign[ -]?in|log[ -]?in) )?(?:kinds|types) are in scope"
_TIME_SELECTION = re.compile(
    rf"{_SCOPE_ANSWER}{_SCOPE_ACTION} (?:all (?:the )?(?:dates|days)|every (?:day|date)|"
    rf"{_DETERMINER}{_COMPLETE} (?:period|time range|(?:time )?span)) {_EVIDENCE_SOURCE}"
)
_ACCOUNT_SELECTION = re.compile(
    rf"{_SCOPE_ANSWER}(?:{_SCOPE_ACTION} (?:all (?:the )?accounts|every account) {_EVIDENCE_SOURCE}|"
    rf"(?:everyone|everybody) in {_BOUND_FILE} is in scope)"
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
    rf"^(?:any|anything|what|(?:in|across|looking (?:at|over|across))\b[^.;!?]{{1,110}}, (?:any|anything|what))\b"
    rf"[^.;!?]{{0,120}}{_ASSESS.pattern}"
)
_NOUN_CONTEXT = re.compile(
    r"(?:a|one|the|my|our) [\w' -]{1,48} (?:saw|noticed|observed|reported) "
    r"(?:a|an|one|the) (?:unfamiliar|unknown|unexpected) device[.]"
)
_DIRECT_TOPICS = (
    (r"\blocations?\b", "records for a specific location"),
    (r"\b(?:kiosks?|shared workstations?)\b", "sign-ins from shared devices such as kiosks"),
    (r"\bdevices?\b", "sign-ins from particular devices"),
    (r"\bmanaged laptops?\b", "sign-ins involving managed laptops"),
    (r"\bmobile (?:entries|events|logins|sign[ -]?ins)\b", "mobile sign-ins"),
    (r"\b(?:specific|particular|the email) (?:app|application)s?\b", "sign-ins for a particular app"),
    (r"\bservice (?:identities|accounts)\b", "sign-ins for service identities"),
    (rf"\b(?:failed|failure) {_RECORD}\b", "failed sign-ins"),
    (r"\bsuccessful\b", "successful sign-ins"),
    (rf"\b{_RECORD} (?:already )?(?:marked|flagged) for follow[ -]?up\b", "sign-ins marked for follow-up"),
    (r"\bbrowser (?:logins|sign[ -]?ins)\b", "browser sign-ins"),
    (r"\bremote (?:logins|sign[ -]?ins)\b", "remote sign-ins"),
    (r"\b(?:marked|flagged|rated) (?:as )?(?:high[ -]risk|risky)\b", "records marked as risky"),
)
_ADMIN_GROUP = r"(?:admin(?:istrative)?|privileged)"
_ADMIN_SCOPE = re.compile(rf"\b{_ADMIN_GROUP} (?:accounts|{_RECORD})\b")
_ACCOUNT_REST = (
    r"(?:(?:everybody|everyone) else|all (?:the )?other accounts|every other account|"
    r"(?:all (?:the )?|the )remaining accounts)"
)
# A named cohort and its complete remainder must refer to the same supplied
# export. Keep the administrative and privileged account terms distinct.
_ACCOUNT_PARTITIONS = tuple(
    (
        re.compile(rf"\b(?:the )?{group} accounts\b"),
        re.compile(
            rf"{_SCOPE_ANSWER}{_VOICE}?(?:include|cover|review|assess|check) "
            rf"(?:(?:the )?{group} accounts and {_ACCOUNT_REST}|"
            rf"{_ACCOUNT_REST} and (?:the )?{group} accounts) {_EVIDENCE_SOURCE}"
        ),
    )
    for group in (r"admin(?:istrative)?", "privileged")
)
_SUCCESS = rf"(?:success(?:es)?|successful(?: {_RECORD})?)"
_FAILURE = rf"(?:failures?|failed(?: {_RECORD})?)"
_OUTCOME_PAIR = re.compile(
    rf"\b(?:{_SUCCESS} (?:and|or|versus) {_FAILURE}|{_FAILURE} (?:and|or|versus) {_SUCCESS})\b"
    r"(?! (?:too|also|as well)\b)"
)
_OUTCOME_SELECTION = re.compile(r"\b(?:which|what) (?:results?|outcomes?)\b")
# The unresolved inclusion of a cohort differs from an explicit choice to
# restrict the review to that cohort. Look for the inclusion cue and its object.
_INCLUSION_QUESTION = re.compile(
    r"\b(?:whether|if) (?:(?:to|(?:it|the (?:scope|review)) "
    r"(?:should|would|is meant to)|it\x27s meant to|(?:i|we) should) include "
    r"(?P<object>[^.!?;,]+)|(?:those|they|these) (?:are|should be) (?:part of|in scope|included)\b)"
)
_REFERENTIAL_INCLUSION = re.compile(rf"(?:them|those|these)(?: {_RECORD})?")
_INCLUSION_LIMIT = re.compile(r"\b(?:only|just|or)\b")
_ACCOUNT_SCOPE = re.compile(
    r"\b(?:which|one|specific|other|all|my|our|first|last) (?:\w+ )?accounts?\b|"
    r"\b(?:account was singled out|accounts in)\b"
)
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
_SHIFT = r"(?:work )?shifts?"
_NO_SHIFT_SELECTED = re.compile(
    rf"\bno {_SHIFT} (?:is |was )?(?:selected|specified|chosen|assigned)\b"
)
_SHIFT_SELECTION = re.compile(
    rf"\b(?:(?:which|what) {_SHIFT}|"
    rf"(?:during|for|by|only) (?:a |one |the )?(?:(?:day|night|morning|evening|"
    rf"afternoon|overnight|first|second|third|this|last|previous|next|specific|selected) ){{0,2}}{_SHIFT}(?![\w\x27-])|"
    rf"{_SHIFT} (?:field )?(?:(?:is|was|stays|remains|left) ){{0,2}}(?:blank|unset|unselected|undecided|unspecified)|"
    rf"{_NO_SHIFT_SELECTED.pattern}|without a {_SHIFT} (?:selected|specified|chosen|assigned)|"
    rf"leav(?:e|es|ing) (?:the )?{_SHIFT} (?:field )?(?:blank|unset|unspecified))\b"
)
_TIME_RELATIVE = re.compile(r"\b(?P<boundary>day of|around) the (?P<event>alert|incident|event)\b")
_CHOOSE_BETWEEN = re.compile(
    r"\b(?:choos(?:e|ing)|pick(?:ed|ing)?|torn|undecided|decid(?:e|ing)|settled|"
    r"scope is (?:still )?open|chosen(?: yet)?) between\b"
)


@dataclass(frozen=True)
class _Scope:
    alternative: str
    dimension_answer: re.Pattern[str] | None = None
    partition_answer: re.Pattern[str] | None = None


def _normalize(text: str) -> str:
    """Decline long input as a whole instead of truncating a possible qualification."""
    return " ".join(text.casefold().replace("’", "'").split()) if len(text) <= 2000 else ""


def _different_assessment(query: str) -> bool:
    return bool(_OTHER_VERDICT.search(query)) or any(
        not _ACTIVITY_TERMS.fullmatch(target["target"]) for target in _ASSESSMENT_TARGET.finditer(query)
    )


def _requests_assessment(query: str, request: re.Pattern[str] = _REQUEST) -> bool:
    """Find a requested verdict, allowing a neighboring clause to name the evidence."""
    named_concern = False
    query = re.sub(r", (?:taken together|as a group|as a whole),", "", _REVIEW_CONTEXT.sub("", query))
    for sentence in _SENTENCE.split(query):
        if request is _REQUEST and sentence.endswith("?") and _EVIDENCE_QUESTION.match(sentence):
            return True
        for part in _CLAUSE.split(sentence):
            clause = part.strip()
            if not clause:
                continue
            if request.search(clause) and _ASSESS.search(clause):
                return True
            if request is _REQUEST and named_concern and _PLAIN_REVIEW.fullmatch(_SOURCE_REFERENCE.sub("", clause)):
                return True
            named_concern = bool(_CONCERN.search(clause))
    return False


def _time_detail(selection: str, unresolved: bool) -> str | None:
    """Describe known windows using only bounded vocabulary from the question."""
    if _SHIFT_SELECTION.search(selection):
        return "sign-ins during a specific shift"
    if unresolved and re.search(r"\bbefore and after (?:a|the) (?:password )?reset\b", selection):
        return "sign-ins from one side of the password reset"
    explicit = re.search(
        r"\b(?:work hours|business hours|office hours|weekend|weekday|latest day|earliest day|"
        r"halfway(?: through)?)\b",
        _CHOOSE_BETWEEN.sub("", selection),
    )
    if explicit:
        if explicit[0].startswith("halfway"):
            return "sign-ins starting halfway through the export"
        article = "" if explicit[0].endswith("hours") else "the "
        return f"sign-ins during {article}{explicit[0]}"
    if re.search(r"\bovernight\b", selection):
        return "sign-ins from the overnight period"
    if window := _TIME_WINDOW.search(selection):
        return f"sign-ins in the {window[0]}"
    if relative := _TIME_RELATIVE.search(selection):
        preposition = "on the " if relative["boundary"] == "day of" else ""
        return f"sign-ins {preposition}{relative['boundary']} the {relative['event']}"
    if _TIME_SCOPE.search(_CHOOSE_BETWEEN.sub("", selection)) or (
        unresolved
        and re.search(
            r"\b(?:period|stretch|cutoff|time (?:range|window)|(?:which|what) (?:days|dates|hours))\b",
            selection,
        )
    ):
        return "a specific time range"
    return None


def _account_partition(query: str, selection: str) -> re.Pattern[str] | None:
    """Identify a single unresolved choice to include an account group or its remainder."""
    uncertain = list(_UNCERTAIN_SCOPE.finditer(query))
    if len(uncertain) != 1:
        return None
    clause = _SENTENCE.split(query[uncertain[0].start() :], maxsplit=1)[0]
    inclusion = _INCLUSION_QUESTION.search(clause)
    target = inclusion["object"] if inclusion else None
    if not target or _INCLUSION_LIMIT.search(target):
        return None
    cohorts = [(group, answer) for group, answer in _ACCOUNT_PARTITIONS if group.search(selection)]
    if len(cohorts) != 1:
        return None
    group, answer = cohorts[0]
    if group.search(target) or re.search(rf"\b{_ACCOUNT_REST}\b", target):
        return answer
    return None


def _scope_detail(query: str, *, allow_single: bool = False) -> _Scope | None:
    """Describe an unresolved boundary and identify unambiguous scope answers."""
    conditions = _REVIEW_CONTEXT.sub("", _NO_FILTER.sub("", _ANSWER_SUFFIX.sub("", query)))
    conditions = re.sub(r"^(?:i|we) only (?:need|want) a (?:quick|short) (?:rundown|review|answer)[.] ", "", conditions)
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
    topics = sorted(
        (match.start(), pattern, label) for pattern, label in _DIRECT_TOPICS if (match := re.search(pattern, selection))
    )
    if (
        unresolved
        and _OUTCOME_PAIR.search(selection)
        and (_OUTCOME_SELECTION.search(selection) or _CHOOSE_BETWEEN.search(selection))
    ):
        return _Scope("only successful sign-ins or only failed sign-ins")
    if topics:
        _, pattern, label = topics[0]
        if label == "remote sign-ins" and cohort and "remote" in cohort:
            label = cohort
        if inclusion := _INCLUSION_QUESTION.search(query):
            target = inclusion["object"]
            refers_to_cohort = target is None or _REFERENTIAL_INCLUSION.fullmatch(target)
            named_inclusion = target and re.search(pattern, target) and not _INCLUSION_LIMIT.search(target)
            if named_inclusion or (refers_to_cohort and len(topics) == 1 and not cohort):
                return _Scope(f"or exclude {label}")
        return _Scope(f"or only {label}")
    time = _time_detail(selection, unresolved)
    administrative = _ADMIN_SCOPE.search(selection)
    if administrative or (unresolved and _ACCOUNT_SCOPE.search(selection)):
        if administrative:
            group = "privileged" if administrative[0].startswith("privileged") else "administrative"
            label = f"sign-ins for {group} accounts"
        else:
            label = "sign-ins for a particular account"
        dimension = _ACCOUNT_SELECTION if not (time or cohort or record_selector) else None
        # An account-only answer cannot also settle devices, locations or timing.
        partition = _account_partition(query, selection) if dimension else None
        return _Scope(f"or only {label}", dimension, partition)
    if time:
        dimension = _TIME_SELECTION if not (cohort or record_selector) else None
        return _Scope(f"or only {time}", dimension)
    if unresolved:
        return _Scope(f"or only {cohort or 'a specific sign-in or group of records'}")
    # A timing restriction still matters when it contains a choice idiom.
    if _TIME_SCOPE.search(selection):
        return _Scope("or only a specific time range")
    return None


def _blocked(query: str, assessment: bool) -> bool:
    """A refusal, hypothetical or competing directive prevents this workflow."""
    decision = _ANSWER_SUFFIX.sub("", query) if assessment else query
    decision = _NO_FILTER.sub("", _UNFAMILIAR_SIGNIN.sub("", decision))
    decision = re.sub(r"\bgive (?:us|me|you) pause\b", "", decision)
    for match in _DEFERRED_PERMISSION.finditer(decision):
        clause = re.split(r"[.!?;]", decision[match.end() :], maxsplit=1)[0]
        if not _SCOPED_PERMISSION.search(clause):
            return True
    # Mentioning a count while describing an undecided scope does not
    # request a count. Leave a separate instruction to count intact.
    decision = _UNCERTAIN_COUNT.sub(r"\1", decision)
    decision = _UNCERTAIN_SCOPE.sub("", _VERDICT_UNCERTAINTY.sub("", decision))
    # An empty time selection is a scope question. Keep other refusals.
    decision = _NO_SHIFT_SELECTED.sub("", decision)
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
    query = _QUOTED.sub(" ", _normalize(text)).strip()
    different_assessment = _different_assessment(query)
    assessment = not different_assessment and _requests_assessment(query, _SINGLE_REQUEST if allow_single else _REQUEST)
    signin = bool(_SIGNIN.search(query))
    context = _HANDOFF_CONTEXT.sub("", _REVIEW_CONTEXT.sub("", query))
    context = re.sub(r"^the handoff (?:mentions|describes|notes) [^.!?;]+[.] ", "", context)
    return _Request(
        query,
        assessment,
        signin,
        different_assessment or _blocked(query, assessment and signin),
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


def _resolves_scope(original: _Request, reply: str) -> bool:
    """Parse a full-input directive and only compatible additional details."""
    if original.scope is None or original.other_goal or not (original.signin or _ACCOUNT.search(original.query)):
        return False
    inherited_goal = original.assessment and original.signin
    conditions = _SCOPE_UNCERTAINTY.sub("", _ASSESSMENT_IF.sub("", original.query))
    # A condition on a proposed subset can be resolved with a fresh, explicit
    # assessment request. A condition on permission survives a scope answer.
    subset_condition = re.compile(r"\bif you just look at (?:the |a )?(?:right )?(?:part|slice|subset) of\b")
    if _CONDITIONAL_REVIEW.search(subset_condition.sub("", conditions)):
        return False
    if subset_condition.search(conditions):
        inherited_goal = False

    choice = _normalize(reply)
    if _QUOTED.search(choice):
        return False
    choice = _SCOPE_INCLUSION.sub("", choice.removesuffix(".").removesuffix("!"))
    # Keep modifiers with their objects. A clause lifting a filter must also
    # name the entire supplied input in a separate affirmative directive.
    choice = re.sub(r", (?=in (?:full|its entirety)\b)", " ", choice)
    choice = re.sub(r"\bfor the scope, ", "", choice)
    choice = re.sub(r"^yes,? ", "", choice)
    choice = re.sub(
        rf"^({_WIDEN_SCOPE.pattern}) and (?={_SCOPE_ACTION} {_WHOLE}\b)",
        r"\1. ",
        choice,
    )
    scope = original.scope
    if inherited_goal and any(
        answer and answer.fullmatch(choice) for answer in (scope.dimension_answer, scope.partition_answer)
    ):
        return True

    assessed = False
    selected = False
    parts = re.split(r"([,.!?;]+)", choice)
    for part, punctuation in zip(parts[::2], [*parts[1::2], ""], strict=True):
        clause = re.sub(r"(?:^please | please$)", "", part.strip()).strip()
        if not clause or clause == "please":
            continue
        if _REPLY_GOAL.fullmatch(clause):
            assessed = True
            continue
        if "?" in punctuation:
            return False
        widening = _WIDEN_SCOPE.fullmatch(clause)
        if re.fullmatch(_ALL_KINDS, clause) or (
            widening and not _blocked(widening["limit"] or widening["filter"], assessment=False)
        ):
            continue
        if _REPLY_INCLUSION.fullmatch(clause) and not _LIMITED_SCOPE.search(_NO_FILTER.sub("", clause)):
            continue
        if _REPLY_RELATION.fullmatch(clause):
            continue
        directive = _SCOPE_DIRECTIVE.match(clause)
        if directive is None or _blocked(directive[0], assessment=True):
            return False
        tail = clause[directive.end() :].strip()
        if _TWO_SOURCES.search(original.query):
            tail = re.sub(r"^from both (?:systems|sources)\b", "", tail)
        for detail in _REPLY_DETAIL.split(tail.strip()):
            if not detail:
                continue
            if _REPLY_GOAL.fullmatch(detail):
                assessed = True
                continue
            if not (
                _REPLY_RELATION.fullmatch(detail)
                or (_REPLY_INCLUSION.fullmatch(detail) and not _LIMITED_SCOPE.search(_NO_FILTER.sub("", detail)))
            ):
                return False
        assessed |= bool(_ASSESS.search(directive[0]))
        selected = True
    return selected and (inherited_goal or (assessed and bool(_SIGNIN.search(choice))))


def accepts_reply(question: str, reply: str | None) -> bool:
    """A reply may clarify intent. Broadening a review requires explicit scope."""
    original = _interpret(question)
    if reply is None or original.blocked:
        return False
    if not original.scope:
        return asks_for_assessment(reply)
    return _resolves_scope(original, reply)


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
        question = f"Should I assess the entire export for unusual sign-ins, {detail.alternative}?"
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
