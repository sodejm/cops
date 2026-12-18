"""Decide when a question can start the local sign-in assessment.

Interpret the requested outcome separately from the choice of records. A
refusal, a deferred decision about permission, or a different task requires
a fresh request. Only a requested review can inherit an answer about scope.
The caller validates the file and its size after this text-only check. A
single-event request follows a separate path and must match one event.
"""

import json
import re
from argparse import Namespace
from dataclasses import dataclass

from cops.routing.detection_quality import matches_bundled_review, needs_suite_choice

_SIGNIN = re.compile(
    r"\b(?:sign(?:ed|ing)?[ -]?ins?|log(?:ged|ging)?[ -]?ins?|account access|authentication attempts?)\b"
)
_RECORD = r"(?:sign[ -]?ins?|log[ -]?ins?|records?|rows?|events?|attempts?|entries|entry|evidence)"
_FILE = r"(?:file|export|dataset|attachment|log)"
_ACCOUNT = re.compile(r"\b(?:accounts?|user activity)\b")
_REVIEW_VERB = (
    r"(?:check|review|assess|flag|(?:take a (?:look|pass) |have a look |look )(?:over|across|at|through)|"
    r"read (?:it|the (?:file|export|attachment)) end[ -]to[ -]end|"
    r"make a (?:first |quick )?pass over|read all of|(?:go|walk|scan|read|sift) through|"
    r"size up|compare|investigate|determine|verify|consider|evaluate|judge|"
    r"(?:tell me|let me know|say|see) (?:whether|if|what)|give me (?:a |your )?(?:view|assessment|read|brief on)|"
    r"(?:help me )?(?:spot|find|look for|point out|call out|highlight)|use)"
)
_REVIEW_NOUN = (
    r"(?:(?:quick )?read|review|assessment|check|"
    r"(?:(?:closer|second) )?look|(?:unusual|odd)[ -]activity (?:check|review|assessment))"
)
_STANDOUT = r"(?:stands?|jumps?|sticks?) out"
_ASSESS = re.compile(
    r"\b(?:unusual(?:ly)?|suspicious(?:ly)?|unexpected(?:ly)?|surprising|abnormal|anomal(?:y|ies|ous)|"
    r"outliers?|peculiar|irregular|uncharacteristic|odd|risky?|"
    r"concerning|concerned|worried|legitimate|normal|ordinary|routine|strange|questionable|business as usual|"
    rf"{_STANDOUT}|weird|consistent|dodgy|out[ -]of[ -]pattern|rais(?:e|es|ed) (?:any )?eyebrows|"
    r"atypical|breaks? the usual pattern|sketchy|cause for concern|anything to worry about|rais(?:e|es|ed) (?:any )?red flags?|"
    r"out[ -]of[ -](?:the[ -]ordinary|character|place)|"
    r"surprises?|(?:isn'?t|is not) typical|(?:looks?|seems?) amiss|rais(?:e|es|ed) an eyebrow|worry (?:you|us|me)|"
    r"stranger than (?:we|you)(?:'d| would) expect|"
    r"what (?:we|you)(?:'d| would) expect|"
    r"(?:looks?|seems?|anything|something) (?:off|wrong)|(?:anything|something) funny|"
    r"(?:doesn'?t|does not) (?:look right|fit(?: in| the rest)?)|(?:needs?|warrants?|merits?) (?:a )?follow[ -]?up|"
    r"what you make of (?:the |these |those )?(?:sign[ -]?ins|log[ -]?ins)|"
    r"worth following up|should (?:we |i )?follow up(?: on)?|"
    r"(?:anything|something) (?:the (?:next )?(?:shift|analyst|team)|we|i) should look at|"
    r"(?:worth|needs?|deserves?|merits?|warrants?|(?:should |make you )?take) (?:a )?(?:closer|second) look|"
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
_CONCERN_ADJECTIVE = r"(?:unusual|suspicious|abnormal|odd|strange|unexpected|concerning|questionable|risky)"
_ASKING_FOR_ASSESSMENT = r"i(?:'m| am) asking for (?:a |an )?(?:read|assessment|check) on"
_DIRECT_ASSESSMENT = re.compile(rf"\b{_ASKING_FOR_ASSESSMENT}\b")
_REQUEST = re.compile(
    rf"^(?:please |first )?(?:{_VOICE}?(?:{_REVIEW_VERB}|examine)|take a look|give|"
    rf"{_OPERATOR_INTENT} (?:the |these |those )?{_SIGNIN.pattern} (?:checked|assessed|reviewed) for|"
    rf"{_OPERATOR_INTENT} (?:you to|to|your (?:take|assessment|read) (?:of|on)|help (?:checking|reviewing)|an? "
    rf"(?:{_CONCERN_ADJECTIVE} (?:sign[ -]?in|log[ -]?in) )?(?:{_REVIEW_NOUN}|quick take)|for)|"
    r"(?:can|could) we (?:review|check|assess)|"
    r"(?:can|could) (?:i|we) get an (?:unusual|odd)[ -]activity (?:check|review|assessment) (?:of|on)|"
    rf"{_ASKING_FOR_ASSESSMENT}|"
    r"(?:can|could) (?:i|we) get (?:a|an|your) (?:read|assessment) on (?:if|whether)|"
    rf"{_VOICE}(?:tell (?:me )?(?:which|whether|if)|do (?:an? )?(?:sweep of|{_CONCERN_ADJECTIVE}[ -](?:log[ -]?in|sign[ -]?in) check))|"
    r"what(?:'s| is) (?=(?:odd|worth|out of|unusual)\b)|"
    r"what seems (?=out of (?:place|character))|(?:tell me )?which (?=(?:sign[ -]?ins|log[ -]?ins|ones) (?:seem|look|appear)\b)|"
    r"identify (?=(?:any )?(?:unusual|suspicious|odd) (?:sign[ -]?ins|log[ -]?ins)\b)|"
    r"what (?=(?:in |would you call out|jumps? out|stands? out|sticks? out|looks?))|"
    rf"how (?={_ASSESS.pattern})|is|are|was|were|did|does|do|should|would)\b"
)
_QUOTED = re.compile(r'"[^"]*"|“[^”]*”|(?<!\w)\x27[^\x27]+\x27(?!\w)|\x60[^\x60]*\x60')
# Even an unfinished quotation may contain a limit. Apostrophes within
# words and trailing possessives are part of the surrounding request.
_QUOTE_MARK = re.compile(r'["“”\x60]|(?<!\w)\x27')
# A reported selector can limit consent, while quoted directions cannot grant it.
_REPORTED_SCOPE = re.compile(
    rf"\b(?:the|a|our|my) (?:ticket|request|handoff|notes?|instructions?) "
    rf"(?:says?|specif(?:y|ies)|calls? for|refers? to|mentions?) (?P<quote>{_QUOTED.pattern})"
    r"(?: without (?:giving|providing|naming) (?:a|the) (?:record )?reference)?"
)
_QUOTED_RECORD_SELECTOR = re.compile(
    rf"(?:that one|(?:(?:a|the|that|this) )?(?:one|single|specific|selected|particular) {_RECORD})"
)
_NON_ACTIVITY = (
    r"(?:billing|purchases?|expenses?|invoices?|invoice[ -]?activity|account (?:access )?settings|"
    r"configuration|schema|formats?|formatting|file sizes?|field names?|column (?:order|names?|headings?))"
)
_OTHER_VERDICT = re.compile(
    rf"\b{_NON_ACTIVITY} (?:worry|concern|surprise)s? (?:you|us|me)\b|"
    rf"{_ASSESS.pattern} {_NON_ACTIVITY}\b|"
    rf"\b{_NON_ACTIVITY} (?:looks?|seems?|is|are|was|were) {_ASSESS.pattern}"
)
# These conversational verdicts can just as easily describe an unrelated
# subject. Require the question to name the activity or ask about a finding.
_INFORMAL_VERDICT = re.compile(r"\b(?:surprising|worry (?:you|us|me)|rais(?:e|es|ed) an eyebrow)\b")
_ACTIVITY_SUBJECT = re.compile(
    rf"\b(?:{_RECORD}|activity|behaviou?r|anything|something|what|which ones?)"
    r"(?: in (?:the|this) (?:(?:entire|whole|full) )?(?:(?:sign[ -]?in|login) )?(?:file|export|attachment))?"
    r"(?: looks?| seems?| is| are| was| were| that)?(?= (?:surprising|worry|rais(?:e|es|ed) an eyebrow)\b)|"
    rf"\bsurprising (?:{_RECORD}|activity|behaviou?r)\b"
)
_ASSESSMENT_TARGET = re.compile(
    rf"\b(?:for|an?|flag|highlight|identify|report) {_CONCERN_ADJECTIVE}"
    r" (?P<target>account access|[\w-]+)"
)
_ACTIVITY_TERMS = re.compile(
    rf"(?:{_RECORD}|activit(?:y|ies)|behaviou?r|attempts?|patterns?|signals?|observations?|"
    r"account access|access|authentication|things?|sessions?|use|changes?|results?|sign|log)"
)
# A file mentioned as background does not make another object of
# "review X for anomalies" or "anomalies in X" a sign-in assessment.
_FINDING_SUBJECT = re.compile(
    rf"\b(?:(?:review|check|inspect|assess) (?P<before>[\w -]{{1,64}}?) for (?:anything|something|anomalies)\b|"
    rf"do(?:es)? (?:the|my|our|that) (?P<question>[\w -]{{1,64}}?) (?:look|seem|appear) {_CONCERN_ADJECTIVE}\b|"
    rf"(?:{_CONCERN_ADJECTIVE}(?: activity)?|anomalies) (?:about|in|on|with) (?P<after>[\w -]{{1,64}}))"
)
_EVIDENCE_SUBJECT = re.compile(
    rf"\b(?:{_FILE}|{_RECORD}|activity|devices?|locations?|networks?|lot|list|history|report|it|them|ones?|account|accounts|access)\b|^(?:this|these|that|those)$"
)
# A terminal qualification can describe the answer to an assessment.
# Remove it only when checking for refusals and competing goals. An earlier
# "not" or "summarize" still blocks both the initial request and a retry.
_ANSWER_SUFFIX = re.compile(r"\s+(?:or not|and summarize (?:the |your )?findings)[.?!]?$")
# A request to cite the findings does not select the input records.
_FINDINGS_SUFFIX = re.compile(
    rf"\b(?:point me to|point out|highlight|call out|flag) any (?:{_RECORD} )?that "
    r"(?:catch your eye|stands? out|looks? (?:odd|unusual|suspicious)|"
    r"(?:don't|do not) (?:look|seem) (?:normal|ordinary|routine))[.?!]?$"
)
# First-person uncertainty about a record is different from a refusal to
# review it. Exempt only the specific context, then check the rest for a veto.
_UNFAMILIAR_SIGNIN = re.compile(
    r"\bi (?:don'?t|do not) recogni[sz]e (?:the|this|that|these|those|my) "
    r"(?:account )?(?:sign[ -]?ins?|log[ -]?ins?)\b"
)
# Treat contracted and full negatives alike in decisions and refusals.
_CANNOT = r"(?:can'?t|can ?not)"
# Genuine uncertainty about what to include is still unresolved even when
# the question elsewhere asks clearly for an unusual-activity assessment.
_UNCERTAIN_SCOPE = re.compile(
    # A second clause can borrow its subject ("I have X but haven't
    # decided ..."). Check it for deferred permission as well as scope.
    r"\b(?:(?:(?:i|we) )?(?:haven'?t|have not) (?:yet )?"
    r"(?:decided|settled|pinned down|picked|determined|chosen|agreed|worked out|said|specified)|"
    r"(?:i|we)(?:'m|'re| am| are)? (?:still )?(?:"
    r"(?:just )?not (?:sure|clear) (?:yet )?(?:which|whether|if)|(?:don'?t|do not) (?:yet )?know (?:which|whether|if)|"
    rf"(?:don'?t|do not|{_CANNOT}) (?:remember|recall) (?:which|who|(?:whether|if) (?:that meant|we (?:chose|picked|agreed)))|"
    rf"hazy on (?:which|whether)|{_CANNOT} (?:yet )?decide|unsure|unclear|undecided|uncertain|torn between|"
    r"have yet to decide|thinking about (?=whether|if|which)|debating|"
    r"deciding|choosing|selecting|picking|on the fence (?:about|over)|"
    r"(?:haven'?t|have not) told you (?=whether|which|if)|"
    r"(?:haven'?t|have not) made up (?:my|our) minds?|(?:will|can) decide (?:which|whether)|"
    r"weighing))\b"
)
_UNCERTAIN_COUNT = re.compile(rf"({_UNCERTAIN_SCOPE.pattern}) (?:(?:about )?counting|to count)\b")
# Doubt about the records can describe why a review was requested. Only
# remove the negative when the records themselves are the subject. A later
# mention of unusual activity cannot resolve "I can't tell if we should".
_VERDICT_UNCERTAINTY = re.compile(
    rf"\b(?:i|we) {_CANNOT} tell (?:whether|if) (?=(?:(?:any|some|all)(?: of)? )?"
    rf"(?:the |these |those |my |our )?"
    rf"{_SIGNIN.pattern} (?:are|were|look|seem|add up to) (?:anything |something )?{_ASSESS.pattern})"
)
# A scope without filters does not decline a review. Leave any other
# negative in the same request intact, including a final "actually, no".
_NO_FILTER = re.compile(r"\bno (?:(?:time|event|record) (?:or (?:time|event|record) )?)?filters?\b")
# A later withdrawal overrides an affirmative request even in the past tense.
# Keep "revoked" tied to permission so it does not describe the sign-in itself.
_WITHDRAWAL = re.compile(
    r"\b(?:cancel(?:l?ed|l?ing)?|withdr(?:aw(?:n|ing)?|ew)|(?:retract|rescind)(?:ed|ing)?|"
    r"(?:permission|authori[sz]ation|consent) (?:(?:is|was|has been) )?revoked|"
    r"never ?mind|scratch that|changed (?:my|our) minds?|take (?:it|that) back|"
    r"(?:forget|dismiss|skip) (?:it|that|this)|call(?:ed|ing)? (?:it|that|this) off)\b"
)
_DECLINED = re.compile(
    rf"\b(?:{_CANNOT}|not|don'?t|won'?t|wouldn'?t|never|ignore|avoid|leave .{{0,40}}unassessed|pause|stop|decline|hold off|"
    r"(?:haven'?t|have not) (?:told|asked|authorized) you to|"
    r"hold (?:the |this |our )?(?:sign[ -]?in |log[ -]?in )?(?:review|check|assessment)|"
    r"wait|disregard|abort|no|nope|"
    r"set aside (?=(?:(?:the|these|this|those|our|my) )?(?:attached |supplied )?"
    r"(?:file|export|sign[ -]?ins?|log[ -]?ins?|review|check|assessment)\b)|skip (?:the |these |those )?(?:sign[ -]?ins?|log[ -]?ins?)|"
    r"(?:stay|remain|be (?:kept|left)) (?:unread|untouched|unopened|closed)|"
    r"stand down|declin(?:ed|ing)(?! (?:entries|records|rows|sign[ -]?ins|logins|attempts)\b)|"
    r"skip (?:the|this|that) (?:check|review|assessment)|drop (?:the|this|that) (?:request|review|assessment)|"
    r"(?:leav(?:e|ing)|keep) [^.!?;]{0,60}\b(?:alone|untouched|unopened|unread|closed|on hold)|"
    r"set(?:ting)? (?:this|that|the) [^.!?;]{0,30}\baside|nothing to (?:do|review) here|hypothetic(?:al|ally))\b"
)
_HYPOTHETICAL = re.compile(
    r"\b(?:i|we) (?:might|may|could|will) (?:eventually |later |someday )?ask you to\b|"
    r"\bhow (?:would|could|can|do) (?:i|we)\b|"
    r"(?:^|[.,!?;] *)suppose\b|\b(?:can|could|would) (?:i|we) (?:ask|request) (?:you )?(?:whether|if|for)\b"
)
# An example of a request is not permission to act. Keep the qualifier
# attached to the request so that "the file contains example data" works.
_SPEECH = r"(?:request|question|instruction|prompt|sentence|wording|script|heading|title)"
_EXAMPLE_REQUEST = re.compile(
    r"\b(?:(?:i was|we were) asked to|asked (?:me|us) to say|"
    rf"(?:last|previous|original) {_SPEECH} (?:said|read|was)|"
    r"(?:that|this|it) (?:is|was) (?:just )?a (?:quote|quotation))\b|"
    r"\b(?:for (?:example|illustration|illustrative purposes)|pretend|illustrat(?:e|ing)|"
    r"(?:advice|help|suggestions?) (?:on|about|with) (?:the )?(?:wording|phrasing)|"
    r"(?:wording|phrasing) (?:suggestions?|advice|help)|"
    r"(?:suggest|edit|draft|revise|improve|write|compare) (?:(?:a|the|some) )?(?:better |new )?"
    r"(?:terms?|wording|phrasing)|(?:as|are) (?:words?|terms?) for|"
    r"(?:draft|example|sample) (?:wording|phrasing)|"
    r"(?:example|sample) (?:would|could|should|might|says?|shows?)|"
    rf"(?:example|sample|practice|illustrative|fictional|mock|training|pretend) {_SPEECH}|"
    r"(?:example|sample|illustration|demonstration|practice)(?= (?:only|of|for|reads|would be|is)\b| *[:.!?;]|$))\b"
)
# Look for timing on the decision itself. "We'll decide which accounts
# to include later" is a scope choice that a reply can still resolve.
_REVIEW_OBJECT = r"(?:it|(?:(?:the|this|that|our) )?(?:review|assessment|check|question|request|decision)|this|that)"
_WEEKDAY = r"(?:mon|tues|wednes|thurs|fri|satur|sun)day"
_LATER = (
    rf"(?:later|tomorrow|another (?:day|time)|next (?:week|month|time|session|meeting)|"
    rf"after (?:lunch|(?:(?:the|our) )?(?:meeting|break|call))|at a later (?:date|time)|(?:on|next) {_WEEKDAY})"
)
_POSTPONED_REVIEW = re.compile(
    r"(?<!due )\bnext (?:week|month|session|meeting|time)(?=,|[.!?;]|$)|"
    r"\b(?:defer(?:red|ring)?|postpon(?:e|ed|ing)|on hold|put a pin in|"
    rf"hold (?:off|(?:this|that) thought|{_REVIEW_OBJECT}(?= (?:until|till|for|pending)|[.?!;]|$))|(?:instead of|rather than) now|"
    rf"put {_REVIEW_OBJECT} off|(?:save|leave|keep) {_REVIEW_OBJECT} (?:for|until|till)|"
    rf"(?:save|leave|keep)\b[^.!?;]{{1,96}}\bfor (?:(?:the|our) )?{_LATER}|"
    rf"(?:come|get) back to {_REVIEW_OBJECT}|(?:pick|take) {_REVIEW_OBJECT} up {_LATER}|"
    rf"(?:ask|request)(?: again)? {_LATER}|"
    rf"(?:decide|revisit|review|check|assess|do|run|start|proceed)(?: {_REVIEW_OBJECT})? {_LATER}|"
    r"later, (?:once|when|after)|(?:after|when|once) (?:i|we)(?:'m|'ve|'re| have| are| am)? "
    r"(?:(?:get |come )?back|finish(?:ed)?|return|ready|free|done))\b"
)
# Exempt only a trailing, additive request for suggestions from the
# discussion check. It cannot supply an assessment or waive another limit.
_ADDITIONAL_ADVICE = re.compile(
    r"\band (?:please |also )?(?:provide|give|offer|include|share) "
    r"(?:(?:me|us) )?(?:(?:some|your) )?advice(?: on next steps)?[.!?]*$"
)
# Editing or discussing the request itself gives no permission to inspect
# the records. Retain this context even when an example looks imperative.
_DISCUSS_REQUEST = re.compile(
    r"\b(?:proofread\w*|description|passage|line breaks?|margins?|editing|(?:wording|phrasing)(?! for )|punctuation|formatting|spelling|grammar|page numbers?|"
    r"(?:this|that|the|a|an) (?:sentence|line|phrase)|(?:file|export|attachment) ?name|"
    r"font|buttons?|mockups?|screen|columns?(?! headings?)|advice|guidance only|only guidance)\b|"
    r"\b(?:(?:title|headings?|subject line|agenda item|outline) "
    r"(?:ideas?|for|about|from|of)|(?:help (?:me |us )?with|suggest|propose|check|review|verify|provide|choose) "
    r"(?:(?:a|an|the|my|our|this|that|some|meeting|calendar) ){0,3}"
    r"(?:title|name|wording|phrasing|cover note|outline|headline|heading|subject line)|"
    r"(?:a|the|this) (?:request|question) to (?:look|check|review|assess)|"
    r"(?:file|export|attachment|records?) (?:i [a-z]+ )?(?:stays?|remains?|must (?:stay|remain)) closed)\b"
)
_PERMISSION = (
    r"(?:approval|permission|consent|authori[sz]ation|clearance|sign[ -]?off|go[ -]?ahead|confirmation|green[ -]?light)"
)
_AUTHORIZE = (
    r"(?:approv(?:es?|ed)|consents?|agrees?|authori[sz](?:es?|ed)|sign(?:s|ed)? off|clears? (?:it|this)|"
    r"says? yes|permits?|allows?|ok(?:ay)?s?)"
)
# Only set aside complete background statements. A resolved condition
# needs its own explicit resolution. Leave later refusals in place and
# keep qualifiers such as "the logins require approval to review".
_REVIEW_BACKGROUND = re.compile(
    rf"(?:^|(?<=[.!?;])) *(?:(?:(?:the|these|each|all|some) )?(?:sign[ -]?ins?|log[ -]?ins?) "
    rf"(?:needs?|requires?) (?:(?:prior|manager|supervisor) )?{_PERMISSION}|"
    rf"(?:this|the) (?:file|export|attachment) is an? (?:example|sample)|"
    rf"(?:the|our) (?:meeting|call) was postponed|(?:the|this) sample is synthetic|"
    rf"{_PERMISSION} isn'?t (?:required|needed|pending)(?: anymore)?|"
    rf"the review was on hold\. (?:the|our) (?:owner|manager|supervisor) approved (?:it|this review)|"
    rf"we were waiting for {_PERMISSION}\. we have it now|"
    rf"after {_PERMISSION} was granted, (?:we|i) received (?:the|this) (?:export|file))(?= *[.!;]|$)"
)
# A user can change a record preference in a reply. Treat an explicit
# exclusion of the remainder, or a limited grant, as an access boundary
# even if a separate sentence asks to review every record.
_EXCLUDED_RECORDS = re.compile(
    r"\b(?:(?:outside|out of|beyond) (?:(?:the|our|my|your|allowed|permitted|approved|authori[sz]ed) ){0,3}scope|"
    rf"(?:the rest|the remainder|everything else|(?:the |all )?(?:other|remaining) {_RECORD}) "
    r"(?:is|are|remains?) (?:private|confidential|withheld|restricted)|"
    r"off[ -]limits|(?:exclud(?:e|ing)|omit(?:ting)?|leav(?:e|ing) out|without (?:using|reading|opening)) "
    r"(?:the (?:rest|remainder|others)|(?:all )?others|everything else|all other \w+)|"
    r"(?:(?:limit|restrict)(?:ed|ing)?|confin(?:e|ed|ing)) (?:your |the |this )?(?:review|access|assessment|check) to)\b"
)
# An assessment can describe the observed activity as "unusual account
# access" or ask whether "account access looks odd". Only discount the
# activity phrase in the grant check. Any separate access term still counts.
_ACCESS_CONCERN = rf"(?:(?:potentially|possibly) )?{_CONCERN_ADJECTIVE}"
_OBSERVED_ACCESS = re.compile(
    r"\b(?:(?:for|flag|highlight|identify|report|shows?) "
    r"(?:(?:any )?(?:signs?|evidence|indications?) of )?"
    rf"(?:any )?{_ACCESS_CONCERN} (?:(?:account|user) )?access|"
    rf"account(?:'s)? access (?:(?:look|seem|appear)s?|is|was) {_ACCESS_CONCERN})\b"
)
_ACCESS_TERMS = re.compile(
    rf"\b(?:{_PERMISSION}|access|authori[sz](?:e[ds]?|ing)|approve[ds]?|permit(?:s|ted)?|allow(?:s|ed)?|"
    r"available to (?:you|us|me)|(?:you|we|i) (?:can|may) (?:(?:only|just) )?"
    r"(?:open|use|read|review|inspect|check|assess|share))\b"
)
_LIMITED_GRANT = re.compile(
    r"\b(?:only|alone|just|exclusively|limited|restricted|confined|solely|except|subset|"
    r"(?:this|that|a single) (?:group|selection|batch|cohort)|(?:these|those) (?:records|entries|rows))\b"
)

# A scope clarification cannot grant outstanding permission. Bound the
# optional owner and modifiers to the same clause as the condition.
_PENDING_PERMISSION = re.compile(
    # Remove only the recognized assessment wording and explicit record choices
    # before this check. A separate request to consult someone still blocks access.
    r"\b(?:consult|check with|confirm with|ask(?:ing)?)\b|"
    r"\bget (?:my|our) (?:permission|approval|consent) (?:first|before)\b|"
    r"\b(?:if|when|once|until|after) (?:i|we) confirm\b|"
    # Pending permission may name the records, action or person it covers.
    # Match up to six words in this clause, stopping at common negations.
    rf"\b(?:{_PERMISSION} (?:(?:for|to|from|on) (?:(?!(?:no|not|never|isn't|isnt)\b)[\w'-]+ ){{1,6}})?"
    rf"(?:(?:is|remains|has been|still) ){{0,2}}(?:pending|needed|required|outstanding)|"
    rf"{_PERMISSION} (?:will|may|might|could|would) be (?:given|granted|issued)|"
    rf"(?:has to|have to|will|must|needs? to|may|might|could|would) {_AUTHORIZE}|"
    rf"(?:owner|manager|reviewer|supervisor) is (?:still )?deciding|"
    # An outstanding decision may name its owner between the obligation
    # and the verb. Keep "OK" conditional so a simple acknowledgement
    # does not veto an otherwise explicit request.
    rf"(?:needs?|waiting (?:for|on)|awaiting)(?: [\w'-]+){{0,5}} (?:{_AUTHORIZE}|{_PERMISSION})|"
    rf"(?:may|might|could|would|will|plan to|going to) (?:(?:let|allow|permit) you|"
    rf"(?:get|have|seek|obtain)(?: [\w'-]+){{0,5}} (?:{_PERMISSION}|{_AUTHORIZE}|cleared))|"
    rf"(?:considering|deciding|thinking (?:of|about)|whether to)(?: [\w'-]+){{0,5}} "
    rf"(?:{_AUTHORIZE}|{_PERMISSION}|approving|authori[sz]ing|permitting|allowing)|"
    rf"(?:needs?(?: to (?:get|obtain))?|requires?|lacks?|seeking|waiting (?:for|on|to)|await(?:ing)?|after|upon|pending|"
    rf"subject to|until|(?:have to|must) (?:get|obtain|seek))(?: [\w'-]+){{0,4}} {_PERMISSION}|"
    # The same obligation may govern a time choice and permission.
    # Allow the intervening words of "confirm the date range and get"
    # without crossing a clause boundary or treating dates as approval.
    rf"(?:needs? to|has to|have to|yet to|must)(?: [\w'-]+){{0,7}} {_PERMISSION}|"
    rf"(?:needs?|has|have) to be (?:approved|authori[sz]ed)|"
    rf"(?:if|once|when|unless|until|after|provided that|waiting for)(?: [\w'-]+){{0,4}} "
    rf"(?:{_PERMISSION}|{_AUTHORIZE})|"
    rf"(?:ha(?:s|ve)(?:n'?t| not)) (?:yet )?(?:been (?:given|granted)|received|obtained) "
    rf"(?:(?:the|your|our) )?{_PERMISSION}|"
    rf"(?:yet to|hasn'?t|haven'?t)(?: [\w'-]+){{0,2}} (?:{_AUTHORIZE}|{_PERMISSION})|"
    rf"{_PERMISSION} (?:hasn'?t|isn'?t)|"
    rf"(?:{_PERMISSION}|(?:release|consent|approval) form)(?: [\w'-]+){{0,3}} unsigned|"
    r"(?:hasn'?t|haven'?t) been told (?:that )?(?:it's|it is) (?:ok(?:ay)?|allowed|permitted))\b"
)
_SHORT_LIST = r"(?:devices|accounts|people) on the short list"
_LIST_NOUN = re.compile(
    rf"\b(?:{_SHORT_LIST}|(?:the|this|that) (?:(?:full|complete|whole|entire|exported|sign[ -]?in|login) )?list)\b"
)
# File structure and data quality are distinct objectives, even when the
# operator mentions a concern about the activity in another clause.
_DATA_QUALITY = re.compile(
    r"\b(?:check|verify|assess|validate|review|look for)(?: [\w'-]+){0,8} "
    r"(?:schema|format|missing fields?|duplicates?)\b"
)
_DIFFERENT_TASK = re.compile(
    r"\b(?:how many|count(?:ing)?|draft|edit|rewrite|translate|summarize|"
    r"(?<!sign-in )(?<!sign in )(?<!login )(?<!log-in )list|which hours|what time|"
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
_ASSESSMENT_IF = re.compile(
    r"\b(?:tell me|let me know|know|check|see|determine|verify|assess|judge|evaluate|say|decide) if\b"
)
# A choice of assessment outcomes ("normal or suspicious") does not
# introduce a choice of records. Other alternatives need clarification.
_ANSWER_CHOICES = re.compile(
    rf"{_ASSESS.pattern}(?:\s*,? or (?:does|do) (?:the |this |these )?(?:batch|export|records|sign-ins) "
    rf"(?:look|seem) (?:fairly |mostly )?| or (?:do (?:any|some) )?){_ASSESS.pattern}"
)
_COURTESY = re.compile(r"\bwhen you have (?:a minute|a moment|time)(?=[.!?]|$)")
_REVIEW_CONTEXT = re.compile(
    r", if anything(?=,|[.?!]|$),?|"
    r"\bwithout (?:narrowing|limiting) (?:it|the review) to (?:any |a )?single "
    r"(?:person|account|user) or (?:day|date)(?=[.?!,]|$)|"
    r"^with (?:all (?:of )?(?:the |these )?sign[ -]?ins|every sign[ -]?in) in "
    r"(?:the|this|the supplied) (?:file|export) in view, *|"
    r"(?<=\brequest) from (?:my|our|the) team\b|"
    r"\bwhen (?:you|we) compar(?:e|ing) (?:accounts|locations|devices|times|results)"
    r"(?: and (?:accounts|locations|devices|times|results))* across (?:the |this )?(?:export|file|records)\b|"
    r"\bwhen you (?:check|review|assess|look)(?=[.!?]|$)|"
    r"\bwhen you (?:go|look|read|walk) through (?:the|this) (?:file|export) "
    r"from (?:beginning to end|start to finish|top to bottom)(?=[.!?]|$)|"
    # Require a whole input and a clause boundary. A time or other
    # qualifier after the object must still trigger a scope question.
    r"\b(?:(?:by|after) (?:checking|reviewing|examining|looking at)|when you (?:check|review|examine)) "
    rf"(?:(?:the )?(?:full|entire|whole|complete) {_FILE}|all (?:the )?(?:{_RECORD}|records)|"
    r"every (?:login|sign[ -]?in|record|row|entry))"
    rf"(?: in (?:the|this) {_FILE})?(?: together| (?:i|we)'ve (?:shared|attached|sent))?(?=[.,!?]|$)|"
    rf"\b(?:when you take (?:(?:the )?(?:(?:attached|supplied|full|whole|entire) )?(?:file|export|records)|"
    rf"all (?:the )?{_RECORD}(?: in (?:the|this) {_FILE})?) together|"
    r"after looking at every (?:row|record|entry)|"
    r"from the first (?:login|sign-in|entry|row)(?: on the list)? to the last|"
    r"after you(?:'ve| have) (?:considered|reviewed|read) (?:the )?(?:entire|whole|full) (?:file|export))(?=[.,!?]|$)"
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
_TIME_SLICE = r"(?:busiest|quietest|first|last) (?:hour|day|week)"
_WORK_HOURS = r"(?:work(?:ing)?|business|office)[ -]hours"
_OUTSIDE_HOURS = rf"(?:outside (?:of )?(?:(?:our|normal|regular) ){{0,2}}{_WORK_HOURS}|(?:off|after)[ -]hours)"
_EVENT_WINDOW = r"(?:around|near|close to|either side of|preceding|following(?! up\b)|leading up to|surrounding|while (?:the|our|a))"
_TIME_SCOPE = re.compile(
    r"\b(?:before|after|earlier|later|prior to|since|until|till|through|between|within|(?<!add )up to|as of|"
    rf"(?:morning|afternoon|evening|night) (?:{_RECORD}|account access)|(?:start|end) of (?:the |our |a )?shift|"
    rf"{_TIME_SLICE}|{_WORK_HOURS}|{_OUTSIDE_HOURS}|weekends?|weekdays?|halfway|(?:latest|earliest) (?:day|week)|"
    rf"during|{_EVENT_WINDOW}|starting|ending|yesterday|today|tonight|overnight|recent(?:ly)?|"
    r"(?:this|last|past|previous|next) (?:\w+ )?(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?|"
    r"mornings?|afternoons?|evenings?|nights?|weekends?)|"
    rf"{_WEEKDAY}s?|\d{{1,2}} ?[ap]m)\b|"
    r"\d{1,2}:\d{2}|\d{4}[-/]\d{1,2}[-/]\d{1,2}"
)
_RECORD_SCOPE = re.compile(
    r"\b(?:exclude|excluding|omit|skip|except|other than|apart from|(?:restrict|limit)(?:ed)? to|"
    r"leave out|leaving out|matching|where|whose|failed|successful|latest|earliest|newest|oldest|from|"
    rf"(?:first|last|second|third|fourth|fifth|top|bottom|\d+(?:st|nd|rd|th)) (?:\w+ )?{_RECORD}|"
    rf"{_RECORD} (?:with|without|on|by|at|in|inside|outside|across|that|which|involving|related to|(?:#|number )?\d+)|"
    r"(?:of|for) (?:one|a particular|a specific|the selected) (?:account|app|group|user|device)|"
    r"(?:sign[ -]?ins?|logins?) for (?:a|one|my|our|specific|selected|only the) (?:account|app|group|user|device)|"
    # "Every login for the test account" still selects a subset. Check
    # the account independently of intervening references to the file.
    r"for (?:the|this|that) (?:[\w'-]+ ){0,3}accounts?|"
    # A question about this account's history can refer to the supplied
    # history itself. A named account or team still restricts the input.
    rf"(?!(?<=this )account's (?:log[ -]?in|sign[ -]?in) history\b)"
    rf"(?:group|team|account|user)(?:'s|s') {_RECORD}|"
    rf"{_RECORD} for the [\w'-]+ (?:app|application|group|team|user|device))\b"
)
# Distinguish "from this file" from "from London". Removing just the
# source reference leaves any following condition attached to the record.
_EVIDENCE_FILE = (
    rf"(?:(?:the|this|that|my|our) )?(?:(?:same|original|current|supplied|attached|uploaded|provided|local|"
    rf"redacted|entire|whole|full|complete|sign[ -]?in|log[ -]?in) ){{0,3}}(?:{_FILE}|report)"
)
_SOURCE_REFERENCE = re.compile(
    rf"(?:^| )(?:in|from) (?:{_EVIDENCE_FILE}(?: on hand)?|"
    r"(?:(?:the|this) )?(?:attached|supplied|provided|exported) (?:copy|list)|"
    r"(?:(?:the|these|my|our) )?(?:records|evidence|it|(?:sign[ -]?in|log[ -]?in) (?:list|history)))\b"
)
# A leading description of the supplied history or its stated coverage
# gives context. Do not discard trailing qualifications or later clauses.
_COVERAGE_CONTEXT = re.compile(
    r"^i(?:'m| am) looking at [\w' -]+ history from (?=\w+ to \w+\b)|"
    r"\bduring the (?:morning|afternoon|evening|day|week|month) covered by (?:these|the) records\b|"
    # A future filing step is background. "Before I do" by itself
    # could refer to giving permission or setting a narrower scope.
    r"^(?:i(?:'m| am)|we(?:'re| are)) (?:getting ready|about) to (?:shelve|archive|file) "
    r"(?:the|this|our|my) (?:sign[ -]?in|login) (?:file|export)[.] before (?:i|we) do, |"
    r"^before (?:the |my |our )?next shift, (?=(?:please )?(?:review|check|assess) (?:the )?"
    r"(?:complete|entire|whole|full|all|every) )|"
    r"\bbefore (?:i|we) (?:update|finish|complete) (?:my|our|the) notes(?=[.?!]|$)|"
    r"^before (?:i|we) (?:file (?:this|it)|(?:finish|complete) (?:my|our|the) notes), |"
    r"^before (?:i|we) (?:hand|turn|pass) [^,.!?]+, |"
    r"^i(?:'m| am) (?:covering|working) (?:the )?(?:desk|shift) this (?:morning|afternoon|evening)[.,] "
)
# These expressions describe traversing the input or including both sides
# of a boundary. Strip only the idiom, preserving any actual selector.
_INCLUSIVE = re.compile(
    rf"\b(?:from the first {_RECORD} to the last|every {_RECORD} in scope(?=[.?!]|$)|"
    r"from start to finish|from top to bottom|from beginning to end|from (?:both sides|either side) of the (?:alert|event|reset)|"
    r"(?:go|look|walk|read|scan|sift|take a pass)(?: row by row)? through (?=(?:all )?(?:the |this |these |those |my |every )?(?:full |whole |entire |complete )?"
    r"(?:set of )?(?:redacted |supplied |attached |recorded |provided )?"
    rf"(?:(?:sign[ -]?in |log[ -]?in )?(?:{_FILE}|history|records?|activity|thing)|{_RECORD}|it|the lot|all of (?:it|them))\b)|"
    rf"regardless of (?:location|device)|including every (?:location|device)|"
    rf"covering every account and (?:day|date) in {_EVIDENCE_FILE})\b"
)
_DETERMINER = r"(?:the |this |that |these |those |my |our )?"
_COMPLETE = r"(?:whole|entire|full|complete)"
_SOURCE_COVERAGE = re.compile(
    rf"(?:^| )(?:inside|across) (?:the {_COMPLETE} (?:run|span|length|duration) of )?"
    rf"(?:{_EVIDENCE_FILE}|records|entries|rows|{_DETERMINER}{_COMPLETE} history)\b"
)
# "Every" can quantify a subset. Inspect modifiers without needing a list
# of company names, regions or team names. Stop at the first record noun.
_COUNTED_RECORDS = re.compile(rf"\b(?:all (?:of )?|every |each )(?P<description>(?:[\w'-]+ ){{0,6}}?){_RECORD}\b")
_SOURCE_DESCRIPTION = re.compile(
    rf"(?:its |{_DETERMINER})(?:(?:recorded|supplied|attached|uploaded|provided|exported|local|redacted|{_COMPLETE}) )?"
)
# The first "for" can name a population and the second the assessment.
_GROUP_CHOICE = r"one of (?:our|the|these|those) (?:two|three|four|\d+) (?:departments|groups|teams|shifts)"
_POPULATION = re.compile(
    rf"\b(?:{_SHORT_LIST}|{_GROUP_CHOICE}|(?:folks|people|staff) covering (?:the|this|that) shift)\b|"
    r"\b(?:for|from|in|within) (?:just |only )?(?:one|a single) "
    r"(?:team|department|division|group|region|site|location|office|shift|account|device)\b|"
    rf"\b(?:{_RECORD} for (?:[\w'-]+ ){{1,5}}for (?:anything|something|any|{_ASSESS.pattern})|"
    # A population can follow the review goal. Stay within the same phrase.
    rf"(?:{_RECORD}|{_FILE}) (?:[\w'-]+ ){{0,6}}(?:among(?:st)?|belonging to))\b"
)
_SUPPLIED_BY_USER = (
    r"(?: (?:i|we) (?:already |just )?(?:sent|shared|supplied|provided|attached|gave you)|"
    r" that(?:'s| is) (?:here|attached|supplied)| it contains)?"
)
_SIGNIN_HISTORY = r"(?:(?:sign[ -]?in|log[ -]?in) )?(?:history|log|data)"
_RECORD_UNIT = rf"(?:(?:recorded|sign[ -]?in|log[ -]?in) )?{_RECORD}"
_ALL_RECORDS = rf"(?:all (?:of )?{_DETERMINER}{_RECORD_UNIT}|(?:every|each) {_RECORD_UNIT})"
# With explicit local file options, a complete file description can supply the
# subject of a direct assessment. Match both clauses before removing quotations
# so that a quoted direction, a different subject or a qualification cannot fit.
_ACTIVITY_DESCRIPTION = r"(?:unusual|unexpected|odd|suspicious|strange|out of the ordinary)"
_ACTIVITY_CONCERN = rf"(?:anything {_ACTIVITY_DESCRIPTION}|{_ACTIVITY_DESCRIPTION} activity)"
_COMPLETE_FILE_QUESTION = re.compile(
    rf"{_DETERMINER}(?:(?:supplied|attached|local|provided|redacted) )?(?:file|export|dataset|attachment) "
    rf"(?:has|contains|includes) (?:{_DETERMINER}{_COMPLETE} (?:batch|set)|{_ALL_RECORDS})[.;] "
    rf"(?:does anything (?:look|seem) {_ACTIVITY_DESCRIPTION}|"
    r"(?:is there |are there |(?:please )?(?:(?:can|could|would|will) you )?"
    r"(?:see|check|tell me|let me know) (?:if|whether) there (?:are|is) )"
    rf"(?:(?:any )?signs? of )?{_ACTIVITY_CONCERN})[?.]?"
)
_ALL_EVIDENCE = (
    rf"(?:{_ALL_RECORDS}|everything|{_DETERMINER}{_COMPLETE} "
    rf"(?:(?:(?:original|supplied|attached|provided|sign[ -]?in|log[ -]?in) ){{0,2}}{_FILE}|"
    rf"{_SIGNIN_HISTORY}|set(?: of (?:{_RECORD}|sign[ -]?in records|log[ -]?in records))?))"
)
_EVIDENCE_SOURCE = rf"(?:in|from) {_EVIDENCE_FILE}{_SUPPLIED_BY_USER}"
_BOUND_INPUT = rf"(?:{_ALL_RECORDS}|everything|{_DETERMINER}{_COMPLETE} set)"
_BOUND_FILE = rf"{_EVIDENCE_FILE}{_SUPPLIED_BY_USER}"
_ENTIRETY = (
    r"(?:,? in (?:full|its entirety)| end[ -]to[ -]end| from (?:the )?(?:start|beginning) to (?:the )?(?:finish|end))"
)
_WHOLE_INPUT = (
    rf"(?:{_ALL_EVIDENCE}(?: {_EVIDENCE_SOURCE})?{_SUPPLIED_BY_USER}(?:{_ENTIRETY})?|{_BOUND_FILE}{_ENTIRETY})"
)
_WHOLE = rf"(?:{_WHOLE_INPUT}|them all|all of it)"
_WHOLE_SCOPE = re.compile(rf"\b{_WHOLE}\b")
# Allow an independent preference after an explicit, completed grant. Keep
# modal verbs ("you may ...") and coordinated permission limits together.
_PREFERENCE_AFTER_GRANT = re.compile(
    rf"\b(?:{_PERMISSION} (?:to (?:open|read|review|check|assess|use)|for|covers)|access to|approved) "
    rf"{_WHOLE_INPUT}(?=(?:(?:, (?:but |so )?| (?:but|so) )(?:please )?|,? and please )"
    r"(?:assess|review|check|examine)\b)"
)
# Scope is a complete object plus an action or a reference to the supplied
# source. A bare "yes" cannot resolve a question offering multiple choices.
_SCOPE_ANSWER = r"(?:(?:yes[, ]+)?(?:please )?(?:just )?|for the scope, (?:please )?)"
_SCOPE_ACTION = (
    rf"(?:(?:{_VOICE}|{_OPERATOR_INTENT} (?:you )?to )?"
    rf"(?:go with|go ahead with|go over|do|take|cover|include|work through|{_REVIEW_VERB}|read)|"
    r"(?:i|we) mean|run the (?:check|review|assessment) (?:across|on|over)|"
    r"base the (?:review|assessment) on|(?:let's )?(?:widen|broaden) (?:this|it|the scope) to|"
    r"(?:switch|change) (?:this|that|it|the scope) to(?: an? (?:review|assessment) of)?|"
    r"(?:expand|widen|broaden) the scope to)"
)
_SCOPE_ASSESSMENT = (
    rf"(?:{_VOICE}?look for (?:(?:anything|something) {_ASSESS.pattern}|{_ASSESS.pattern} {_RECORD}) (?:across|in)|"
    rf"{_OPERATOR_INTENT} an? {_REVIEW_NOUN} (?:across|of|on)|"
    rf"(?:judge|assess|evaluate) (?:the )?{_ASSESS.pattern} (?:sign[ -]?in )?activity (?:across|using))"
)
# Only the reply can refer to all the attached records this way. Keep the
# source adjective beside the record noun so it cannot hide a group selector.
_SUPPLIED_RECORDS = rf"all (?:the )?(?:attached|supplied|provided|exported) {_RECORD_UNIT}"
_ENTIRE_SOURCE = r"all of the (?:file|export)"
_REPLY_WHOLE = rf"(?:{_WHOLE}|{_SUPPLIED_RECORDS}|{_ENTIRE_SOURCE})"
_SCOPE_DIRECTIVE = re.compile(
    rf"{_SCOPE_ANSWER}(?:(?:(?:i |we )?(?:pick|choose)|my choice is) {_REPLY_WHOLE}|"
    rf"{_REPLY_WHOLE} (?:is|are) (?:my choice|the scope)|"
    rf"{_SCOPE_ACTION} all (?:sign[ -]?in|log[ -]?in) outcomes {_EVIDENCE_SOURCE}|"
    rf"(?:{_SCOPE_ACTION}|{_SCOPE_ASSESSMENT}) "
    rf"(?:both (?:shifts|groups|outcomes) and )?{_REPLY_WHOLE}(?: now)?|"
    rf"(?:{_SCOPE_ACTION} )?across {_BOUND_INPUT} {_EVIDENCE_SOURCE}|"
    rf"{_BOUND_INPUT} {_EVIDENCE_SOURCE} (?:is|are) in scope|"
    rf"(?:the scope is )?{_BOUND_INPUT} {_EVIDENCE_SOURCE}|"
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
    r"(?:successful and failed|failed and successful) (?:sign-ins|logins|attempts)|"
    r"(?:every|all) (?:team|account|location)s? included|"
    r"(?:records |sign-ins )?from both sides of the (?:reset|alert|event)|"
    r"both (?:groups|systems|sources|sides of the (?:reset|alert|event))|"
    rf"(?:shared )?(?:kiosk|workstation) {_RECORD}|"
    r"(?:scheduled|automated) jobs and (?:the )?people|"
    r"accounts outside (?:the |this )?(?:handoff|alert)|(?:mfa|verification) (?:prompts|challenges)|"
    rf"(?:[\w'-]+ ){{0,3}}(?:activity|{_RECORD}) and the rest of the (?:day|file|export))|"
    r"includ(?:e|ing) (?:the )?(?:sign[ -]?ins?|logins?|attempts) that went through|"
    r"include the ones with no follow[ -]?up mark(?: as well)?|"
    r"regardless of (?:location|device|where (?:it|they) came from|which (?:place|site|location) is listed)|"
    r"whatever the (?:result|outcome|location|device)|(?:successes and failures|failures and successes)|"
    r"across all (?:apps|applications)|(?:all|every) (?:the )?accounts?(?: in it)?|"
    r"(?:can you |you can )?review all (?:the )?accounts in it|"
    r"(?:old and new|new and old) (?:records|entries|sign-ins|logins) alike|"
    r"includ(?:e|ing) (?:the )?(?:passing|blocked|failed|successful) (?:ones|attempts|entries|sign-ins)|"
    r"with (?:all|every) (?:team|account|location)s? included|"
    r"even (?:sign[ -]?ins?|logins?|entries) that (?:aren't|are not) from mobile)"
)
# A purpose or verdict can accompany a whole-input directive. Neither is
# evidence scope on its own, even if it refers to sign-in records.
_REVIEW_PURPOSE = (
    rf"for (?:(?:anything|something) {_ASSESS.pattern}|"
    rf"{_ASSESS.pattern} (?:(?:sign[ -]?in|log[ -]?in) activity|activity|sign[ -]?ins|log[ -]?ins))"
    r"(?: at any time)?"
)
_REVIEW_VERDICT = (
    rf"(?:(?:any |the |these )?{_RECORD_UNIT}(?: in {_WHOLE_INPUT})?|"
    rf"any(?: of (?:them|the sign-ins|the logins))?|they) (?:(?:look|seem|are) )?{_ASSESS.pattern}"
)
_FINDINGS_VERB = r"(?:flag|note|look for|point out|pick out|highlight)"
# Distinguish two possible findings about the same records from two
# possible inputs. Match only a complete purpose. The separate directive
# must still select all records, and additional clauses must still pass.
_ORDINARY_FINDING = r"(?:ordinary|normal|routine)(?:[ -]looking)?"
_UNUSUAL_FINDING = r"(?:unusual|odd|suspicious)(?:[ -]looking)?"
_FINDING_JOIN = r"[ -](?:or|versus)[ -]"
_FINDING_PAIR = (
    rf"(?:{_ORDINARY_FINDING}{_FINDING_JOIN}{_UNUSUAL_FINDING}|"
    rf"{_UNUSUAL_FINDING}{_FINDING_JOIN}{_ORDINARY_FINDING})"
)
_REPEATED_FINDING = re.compile(
    rf"\b(?:{_ORDINARY_FINDING}{_FINDING_JOIN}{_ORDINARY_FINDING}|"
    rf"{_UNUSUAL_FINDING}{_FINDING_JOIN}{_UNUSUAL_FINDING})\b"
)
_VERDICT_RECORDS = r"(?:(?:the|these|those|its|their) )?(?:sign[ -]?ins|log[ -]?ins)"
_PAIRED_VERDICT = (
    rf"(?:{_VERDICT_RECORDS} (?:look|seem|appear|are)|the activity (?:looks|seems|appears|is)) {_FINDING_PAIR}"
)
_PAIRED_PURPOSE = (
    rf"(?:(?:(?:to )?(?:assess|decide|determine|judge|tell me|say)|in assessing|for(?: the assessment of)?) "
    rf"(?:whether|if) {_PAIRED_VERDICT}|"
    rf"(?:assess {_VERDICT_RECORDS} )?(?:as {_FINDING_PAIR}|for {_FINDING_PAIR} activity)|"
    rf"for the {_FINDING_PAIR} assessment)"
)
_REPLY_GOAL = re.compile(
    rf"(?:{_PAIRED_PURPOSE}|(?:(?:check|review|assess)(?: them)? )?{_REVIEW_PURPOSE}(?: now)?|"
    rf"(?:{_FINDINGS_VERB} (?:any )?{_RECORD_UNIT} that|(?:tell me|let me know) which {_RECORD_UNIT}) "
    rf"(?:look|seem|are) {_ASSESS.pattern}|"
    rf"(?:when you |{_VOICE})?(?:determine|assess|check|see|judge|let me know|tell me|say) (?:whether|if) {_REVIEW_VERDICT}|"
    rf"do {_REVIEW_VERDICT}|"
    rf"{_FINDINGS_VERB} (?:(?:anything|something) {_ASSESS.pattern}|(?:any )?"
    rf"{_ASSESS.pattern} (?:sign[ -]?in activity|sign[ -]?ins|login activity|logins))|"
    rf"(?:check|review|assess) (?:all )?(?:the )?(?:sign[ -]?ins|log[ -]?ins) {_REVIEW_PURPOSE}|"
    rf"the question is whether (?:anything|something) {_ASSESS.pattern} in (?:the )?{_RECORD_UNIT}|"
    rf"{_OPERATOR_INTENT} a determination of whether {_REVIEW_VERDICT})"
)
# Only a complete comparison about one source settles the objective. Limit
# the source to unqualified sign-ins or a whole file. In particular, "or"
# elsewhere may separate record sets, a decision or a different task.
_COMPARISON_TIME = r"(?: (?:right now|now|at once))?"
_COMPARISON_SOURCE = rf"(?: (?:in|from) the (?:{_COMPLETE} )?(?:file|export))?"
_EVERY_SIGNIN = rf"every (?:sign[ -]?in|log[ -]?in){_COMPARISON_SOURCE}"
_ALL_SIGNINS = rf"all (?:the )?(?:exported )?(?:sign[ -]?ins|log[ -]?ins){_COMPARISON_SOURCE}"
_SIGNIN_FILE = rf"the {_COMPLETE} (?:sign[ -]?in|log[ -]?in) (?:file|export)"
_COMPARED_RECORDS = rf"(?:{_ALL_SIGNINS}|{_EVERY_SIGNIN}|{_VERDICT_RECORDS}{_COMPARISON_SOURCE})"
_COMPARED_FINDINGS = (
    rf"(?:whether|if) (?:{_VERDICT_RECORDS}{_COMPARISON_SOURCE} (?:look|seem|appear|are)|"
    rf"{_EVERY_SIGNIN} (?:looks|seems|appears|is)) {_FINDING_PAIR}"
)
_NAMED_COMPARISON = rf"an? {_FINDING_PAIR} assessment of {_COMPARED_RECORDS}"
_ASSESSMENT_OF = rf"(?:assessment|judg(?:e)?ment){_COMPARISON_TIME} (?:of|on) {_COMPARED_FINDINGS}"
_DIRECT_COMPARISON = re.compile(
    rf"(?:please )?(?:"
    rf"{_OPERATOR_INTENT} (?:(?:your|an?) {_ASSESSMENT_OF}|{_NAMED_COMPARISON}|"
    rf"{_SIGNIN_FILE} assessed{_COMPARISON_TIME} for {_COMPARED_FINDINGS})|"
    rf"{_VOICE}?give (?:me|us) {_NAMED_COMPARISON}|"
    rf"(?:{_VOICE}|i authorize you to )?(?:review|assess|judge|determine){_COMPARISON_TIME} "
    rf"(?:{_COMPARED_FINDINGS}|(?:{_COMPARED_RECORDS}|{_SIGNIN_FILE}){_COMPARISON_TIME} "
    rf"(?:for {_FINDING_PAIR} activity|as {_FINDING_PAIR}))|"
    rf"assess (?:{_ALL_SIGNINS}{_COMPARISON_TIME}: are they|"
    rf"{_SIGNIN_FILE}{_COMPARISON_TIME}: does the activity (?:look|seem|appear)) {_FINDING_PAIR}|"
    rf"i authorize an assessment of {_ALL_SIGNINS} to see whether they (?:look|seem|appear|are) {_FINDING_PAIR}"
    rf"){_COMPARISON_TIME}[.!?]?"
)
# A purpose or reported need only supplies context for an explicit request
# to ask about records. Neither can initiate a review on its own.
_CHOICE_PURPOSE = re.compile(rf"(?:for an {_ASSESSMENT_OF}|{_NAMED_COMPARISON} is needed{_COMPARISON_TIME})")
_WHOLE_COMPARISON = re.compile(
    rf"(?:please )?(?:{_OPERATOR_INTENT} {_REPLY_WHOLE} assessed for {_COMPARED_FINDINGS}|"
    rf"{_REPLY_WHOLE}(?:,? please)?[.;,] (?:please )?"
    rf"(?:(?:judge|decide|determine|assess)|for the assessment of) {_COMPARED_FINDINGS}|"
    rf"{_REPLY_WHOLE} should be used to (?:assess|judge|decide|determine) {_COMPARED_FINDINGS}|"
    rf"(?:judge|decide|determine|assess) whether {_EVERY_SIGNIN} (?:looks|seems|appears|is) {_FINDING_PAIR})[.!]?"
)
_WIDEN_SCOPE = re.compile(
    r"(?:(?:don't|do not) limit (?:it|the (?:review|scope)) to (?P<limit>[\w -]{1,50})|"
    r"(?:let's )?(?:drop|remove|skip) (?:the |that )?(?P<filter>[\w -]{1,30}) (?:filter|restriction|limit))"
)
_REPLY_RELATION = re.compile(
    r"(?:for (?:the |this )?(?:check|review|assessment)|for that|in it|together|as (?:a whole|one batch))\b"
)
_COORDINATED_GOAL = re.compile(
    rf" and (?=(?:assess|check|review|determine|see|tell me|let me know|say|{_FINDINGS_VERB})\b)"
)
_REPLY_DETAIL = re.compile(
    rf"[,.!?;]+| (?:and )?(?=includ(?:e|ing)\b)|"
    rf"{_COORDINATED_GOAL.pattern}|"
    rf" (?=when you |with (?:all|every) |{_REVIEW_PURPOSE}|across {_WHOLE_INPUT}\b)"
)
# A decision can introduce a separate directive. It cannot grant access or
# stand in for the requested input, and trailing material stays in scope.
_DECISION_LEAD = re.compile(
    rf"(?:actually|(?:i|we)(?:'ve| have)? (?:decided|settled on {_DETERMINER}{_COMPLETE} {_FILE})|"
    r"no need to narrow (?:it down|the scope)|go back to the beginning)"
)
_SCOPE_COHORT = r"(?:accounts|people|locations|sites|offices|devices|computers)"
# A broad inclusion can refer to the original subset ("all of them").
# Accept it only as an aside alongside an independent whole-input selection.
_INCLUSIVE_DETAIL = re.compile(
    r"(?:(?:let's )?(?:include|cover|use) )?"
    r"(?:all of them|everyone|everybody|the rest (?:too|as well)|"
    r"every (?:account|team|location|site|device|computer|outcome)|all (?:the )?outcomes|"
    rf"(?:every date and time|all (?:the )?(?:dates and hours|hours and dates)) {_EVIDENCE_SOURCE}|"
    rf"(?:every {_RECORD_UNIT}|all (?:the )?{_RECORD_UNIT}) instead)"
)
# A past conversation about rows is distinct from a request to exclude rows.
_NOT_DISCUSSED = re.compile(rf"\bincluding the {_RECORD_UNIT} (?:we|i) (?:didn't|did not) discuss(?=[.!;,]|$)")
# These scope-only clauses can accompany a complete directive. They never
# select the complete input themselves.
_REPLY_SCOPE_CONTEXT = re.compile(
    rf"(?:drop the (?:cutoff|marker|boundary)|forget the reference to one {_RECORD}|"
    rf"(?:let's do |include )?all (?:the )?{_SCOPE_COHORT}(?: represented {_EVIDENCE_SOURCE})?|"
    rf"(?:expand|widen|broaden) (?:the scope|it) to (?:everyone|everybody) {_EVIDENCE_SOURCE}|"
    rf"(?:cover|make it) the {_COMPLETE} (?:exported )?(?:time span|period|date range)(?: {_EVIDENCE_SOURCE})?|"
    rf"including {_RECORD} (?:recorded )?(?:before|after) (?:the )?(?:handoff|handover|shift change)|"
    r"both sides of (?:the )?(?:handover|handoff|shift change)|"
    r"include the (?:earlier|later) (?:part|portion) (?:too|as well)|"
    r"including (?:the )?(?:morning|afternoon|evening|night) and everything else (?:recorded )?in it|"
    rf"(?:we want )?both and any other {_RECORD} in (?:it|there)|"
    r"(?:everybody|everyone) in the list|"
    rf"(?:and )?(?:include|use) both (?:device |account )?groups|"
    rf"include every (?:location|account|team) {_EVIDENCE_SOURCE}|"
    rf"(?:and )?include (?:the )?(?:[\w'-]+ ){{0,3}}(?:accounts|devices|contractors|{_RECORD}) "
    rf"and (?:(?:every other (?:account|result)(?: shown)?)|"
    rf"(?:everything else|the rest of the accounts) {_EVIDENCE_SOURCE}|all other results))"
)
# Lifting a named scope selector is never enough to select the whole file.
_RELEASE_SELECTOR = re.compile(
    r"(?:ignore the (?:one|single)[ -](?:row|record) (?:note|reference|selector)|"
    r"without (?:the |that )?(?:noon|morning|lunch|midnight|time) (?:cutoff|filter|limit)|"
    r"there(?:'s| is) no (?:handoff |time |review )?cutoff(?: for this review)?)"
)
_COMPLETE_REPLY_CONTEXT = re.compile(r"from the first (?:sign[ -]?in|log[ -]?in|entry|row) to the last")
# Supply a verb only for a standalone selection, never for a noun phrase
# inside an existing instruction such as "review the whole file, please".
_SCOPE_NAMED_CHOICE = re.compile(rf"^(?:please {_WHOLE_INPUT}|{_WHOLE_INPUT}, please)(?=[.!]|$)")
# Scope answers can omit the goal if the first question already establishes
# it. These forms choose the supplied evidence and consume the entire reply.
# Dimensional choices are valid only when that dimension was the open issue.
_SCOPE_UNCERTAINTY = re.compile(rf"{_UNCERTAIN_SCOPE.pattern}(?: (?:whether|if))?\b")
_CONDITIONAL_REVIEW = re.compile(
    r"\b(?:if|unless|provided that|subject to|pending|once(?!-over)|when|whenever|after (?:i|we|you))\b"
)
_ALL_KINDS = r"all (?:(?:sign[ -]?in|log[ -]?in) )?(?:kinds|types) are in scope"
_TIME_SELECTION = re.compile(
    rf"{_SCOPE_ANSWER}{_SCOPE_ACTION} (?:(?:all (?:the )?(?:dates|days)|every (?:day|date)|"
    rf"{_DETERMINER}{_COMPLETE} (?:period|time range|(?:time )?span)|all (?:of )?the time covered) "
    rf"{_EVIDENCE_SOURCE}|{_EVIDENCE_FILE}'s {_COMPLETE} (?:period|time range|(?:time )?span))"
)
_ACCOUNT_SELECTION = re.compile(
    rf"{_SCOPE_ANSWER}(?:{_SCOPE_ACTION} (?:all (?:(?:of )?the )?accounts|every account) {_EVIDENCE_SOURCE}|"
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
# A question about what the supplied records imply is an assessment question.
_VERDICT_QUESTION = re.compile(
    rf"^what do (?:these|the|those) {_RECORD_UNIT} (?:as a group )?(?:suggest|show|indicate) about whether "
    rf"(?:the |this |that )?(?:{_RECORD_UNIT}|activity|(?:account )?access|behaviou?r) "
    rf"(?:looks?|seems?|is|are|was|were) {_ASSESS.pattern}"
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
# Keep source attribution separate from a trailing "from our shift" limit.
_SHIFT_SOURCE = re.compile(
    r"^i(?:'ve| have)? (?:attached|supplied|provided) (?:the |this )?(?:file|export) from (?:the|my|our) shift[.] |"
    r"^here(?:'s| is) (?:the|my|our) (?:sign[ -]?in|login) (?:file|export) from (?:the|my|our) "
    r"(?:little )?(?:demo|test|sample) account[.] (?=(?:(?:could|can) you |please )?review all of it\b)"
)
# A review can be unambiguous without a verdict adjective when the operator
# asks for an assessment of the supplied log or a review of every entry.
_DOCUMENT_REVIEW = re.compile(
    rf"(?:please )?{_VOICE}?(?:review {_ALL_RECORDS} {_EVIDENCE_SOURCE}|"
    r"give (?:me|us) (?:a (?:brief|short|quick)|an) assessment of (?:the |this )?"
    r"(?:supplied|provided|attached) (?:sign[ -]?in|log[ -]?in) (?:file|log|history|export))\s*[.!?]?"
)
# A follow-up without an adjective must refer to the same sign-in records.
# "I attached logins. Check the invoices for anything to follow up" is unrelated.
_FOLLOWUP_REVIEW = re.compile(
    rf"(?:please )?{_VOICE}?(?:check|review|assess) (?:{_ALL_RECORDS}|{_DETERMINER}{_COMPLETE} "
    r"(?:security )?(?:sign[ -]?in|log[ -]?in) (?:log|history|file|export|extract)) "
    r"(?:for (?:anything|something) (?:i|we|you) (?:need|ought) to follow[ -]?up|"
    r"(?:and )?(?:tell me|let me know) (?:if|whether) there(?:'s| is) "
    r"(?:a )?(?:cause|reason) to look (?:further|closer))[.!?]?"
)
_BATCH_QUESTION = re.compile(
    rf"(?:^|[.!?] )(?:please )?{_VOICE}?(?:check|review|assess) {_DETERMINER}{_COMPLETE} "
    r"(?:batch|set|list|group) of (?:recorded )?(?:sign[ -]?ins|log[ -]?ins)(?: together)?[.] "
    r"(?:are there any that|do any) raise (?:a question|(?:any )?questions)[?]$"
)
_ACTIVITY_QUESTION = re.compile(
    r"(?:sign[ -]?ins|log[ -]?ins) (?:look|seem) as expected\b|"
    r"(?:sign[ -]?ins|log[ -]?ins) raise (?:a question|(?:any )?questions)\b"
)
_PLAIN_REVIEW = re.compile(
    r"(?:please )?(?:(?:can|could|would) you )?(?:take a look|"
    r"(?:look at|check|review|assess) (?:(?:the lot|all of it)|(?:[\w'-]+ )*(?:sign[ -]?ins|logins)))"
)
_EVIDENCE_QUESTION = re.compile(
    rf"^(?:anything funny\b|(?:any|anything|what|"
    rf"(?:in|across|looking (?:at|over|across))\b[^.;!?]{{1,110}}, (?:any|anything|what))\b"
    rf"[^.;!?]{{0,120}}{_ASSESS.pattern})"
)
# These additional forms require the complete sentence. The list of
# records, requested action and verdict must be adjacent. In particular,
# a quoted example or an extra condition cannot authorize a read.
_FULL_SUBJECT = (
    rf"(?:{_WHOLE_INPUT}|{_SUPPLIED_RECORDS}|"
    rf"{_DETERMINER}{_COMPLETE} (?:sign[ -]?in|log[ -]?in) list{_SUPPLIED_BY_USER})"
)
_REPORT_VERB = r"(?:tell me|let me know|say)"
_FULL_REVIEW_INTENT = re.compile(
    rf"(?:(?:(?:i|we)(?:'d like| would like| need| want) {_FULL_SUBJECT} (?:checked|reviewed|assessed)|"
    rf"(?:(?:would|do) you )?mind (?:checking|reviewing|assessing) {_FULL_SUBJECT}) {_REVIEW_PURPOSE}|"
    rf"(?:please )?{_VOICE}?(?:go (?:over|through)|read through|look through|check|review|assess) "
    rf"{_FULL_SUBJECT} and (?:{_REPORT_VERB} which (?:entries|records|events|ones|rows|attempts)|"
    rf"{_FINDINGS_VERB} any that) (?:seem|look|appear) {_CONCERN_ADJECTIVE})"
    r"(?:, please)?[?.!]?"
)
# A copy or an ordered list can describe the supplied batch. Consume the
# source phrase only within a complete request ending in a verdict. An extra
# clause such as "for just one region" must leave the scope unresolved.
_BATCH_ORIGIN = re.compile(
    rf"(?P<action>(?:please )?{_VOICE}?(?:check|review|assess|go (?:over|through)|look through)|"
    r"(?:(?:would|do) you )?mind (?:checking|reviewing|assessing)) "
    rf"(?:(?P<copy>{_ALL_RECORDS}) in (?:this|the) (?:copy|download)|"
    rf"(?P<ordered>{_ALL_RECORDS}|{_SUPPLIED_RECORDS}|(?:the )?(?:attached|supplied|provided) {_RECORD_UNIT}) "
    r"from (?:first to last|the first (?:one )?to the last))"
    rf"(?P<verdict> {_REVIEW_PURPOSE}|[.?] does anything (?:look|seem) {_CONCERN_ADJECTIVE})[?.!]?"
)
# Keep the review object and its requested finding together. A generic
# activity description needs an adjacent statement that names the export.
_SIGNIN_RECORDS = (
    r"(?:(?:sign[ -]?in|log[ -]?in) (?:activity|attempts?|entries|events?|records?|history|file|export|log)|"
    r"sign[ -]?ins?|log[ -]?ins?)"
)
_REVIEWED_RECORDS = re.compile(
    rf"(?:please )?{_VOICE}?(?:{_REVIEW_VERB}|read|examine) "
    rf"(?:all (?:of )?|every |each )?(?:{_DETERMINER}|its )(?:{_COMPLETE} )?{_SIGNIN_RECORDS}"
    rf"(?: as a group)?(?: {_EVIDENCE_SOURCE})?(?:{_ENTIRETY})?(?: now)?"
)
_CONTEXTUAL_ACTIVITY_REVIEW = re.compile(
    rf"(?:please )?{_VOICE}?(?:{_REVIEW_VERB}|read|examine) (?:all |the )?recorded activity(?: now)?"
)
_EXPORTED_SIGNINS = re.compile(
    r"(?:the|this|my|our) (?:redacted )?(?:sign[ -]?in|log[ -]?in) "
    r"(?:export|file|history|log|records?) (?:is|are) (?:attached|supplied|provided)[.]"
)
_FINDING_LOCATION = (
    rf"{_REPORT_VERB} where (?:you )?(?:see|find|notice) "
    rf"(?:anything {_ASSESS.pattern}|{_ASSESS.pattern} activity)"
)
_REPORTED_FINDING = re.compile(
    rf"(?:(?:note|report) (?:anything|what) (?:that )?(?:(?:seems?|looks?|is) )?{_ASSESS.pattern}|"
    rf"{_REPORT_VERB} about any {_CONCERN_ADJECTIVE} (?:ones|{_RECORD})(?: {_EVIDENCE_SOURCE})?|"
    rf"{_FINDING_LOCATION})"
)
_ANAPHORIC_VERDICT = re.compile(
    rf"{_REPORT_VERB} (?:if|whether) (?:any(?: of them)?|they) "
    rf"(?:(?:seem|look|are) )?{_INFORMAL_VERDICT.pattern}"
)
_SIGNIN_FINDING_QUESTION = re.compile(
    rf"(?:tell me )?which (?:sign[ -]?ins|log[ -]?ins)(?: {_EVIDENCE_SOURCE})? "
    rf"(?:seem|look|appear) {_ASSESS.pattern}"
)
_STANDOUT_GOAL = re.compile(
    rf"(?:i(?:'m| am)|we(?:'re| are)) interested in what {_STANDOUT} (?:across|among|in) "
    rf"(?:all )?{_DETERMINER}(?:{_COMPLETE} )?{_SIGNIN_RECORDS}(?: {_EVIDENCE_SOURCE})?[.]"
)
_FOLLOW_FINDINGS_GOAL = re.compile(
    r"(?:(?:can|could|would|will) you |please )(?:look|check|review|examine)(?: now)?"
    r"(?: and tell me what you (?:see|find))?[.!?]?"
)
_NOUN_CONTEXT = re.compile(
    # A separate statement about a workplace does not select records.
    r"(?:(?:i|we) work|our (?:branch|site|office|team) works) near (?:the|our|a) [\w'-]+[.]|"
    r"(?:a|one|the|my|our) [\w' -]{1,48} (?:saw|noticed|observed|reported) "
    r"(?:a|an|one|the) (?:unfamiliar|unknown|unexpected) device[.]"
)
_RECORD_ALTERNATIVE = "or only a specific sign-in or group of records"
# These cues can describe a choice or how records were selected, rather
# than when the sign-ins happened. Use them only to word the question.
_INCIDENTAL_TIME = re.compile(
    rf"\b(?:split between|(?:marked|selected|flagged|picked) earlier|around (?:one|that|a single) {_RECORD})\b"
)


def _cohort_selector(noun: str) -> str:
    """Match a cohort modifying the records, without treating a team mention as a filter."""
    return (
        rf"\b(?:{noun}(?:'s|s')? {_RECORD}|"
        # A qualifier may follow the review goal or the supplied file. Keep
        # the match within the phrase so a separate team mention is context.
        rf"(?:{_RECORD}|{_FILE}) (?:[\w'-]+ ){{0,4}}"
        rf"(?:for|across|outside|inside|within|in|at|by|from)(?: [\w'-]+){{0,4}} {noun})\b"
    )


_DIRECT_TOPICS = (
    (
        _cohort_selector(r"(?:regions?|countries|country|branches|branch|sites?|offices?(?![ -]hours))"),
        "records for a specific location",
    ),
    (_cohort_selector(r"(?:teams?|departments?|divisions?|groups?)"), "records for a specific group"),
    (
        r"\b(?:locations?|(?:from|at) (?:the|those) sites|(?:one|which) (?:site|office))\b",
        "records for a specific location",
    ),
    (r"\b(?:kiosks?|shared (?:workstations?|computers?))\b", "sign-ins from shared devices such as kiosks"),
    (r"\b(?:devices?|computers?|laptops?|tablets?)\b", "sign-ins from particular devices"),
    (r"\bmanaged laptops?\b", "sign-ins involving managed laptops"),
    (r"\bmobile (?:entries|events|logins|sign[ -]?ins)\b", "mobile sign-ins"),
    (r"\b(?:specific|particular|the email) (?:app|application)s?\b", "sign-ins for a particular app"),
    (r"\bservice (?:identities|accounts)\b", "sign-ins for service identities"),
    (rf"\b(?:failed|failure) (?:{_RECORD}|ones)\b", "failed sign-ins"),
    (rf"\b(?:declined|denied) (?:{_RECORD}|ones)\b", "declined sign-ins"),
    (r"\bsuccessful\b", "successful sign-ins"),
    (r"\bblocked (?:ones|entries|attempts|sign-ins)\b", "blocked sign-ins"),
    (r"\b(?:passing (?:ones|entries|attempts|sign-ins)|marked as passing)\b", "passing sign-ins"),
    (rf"\b{_RECORD} (?:already )?(?:marked|flagged) for follow[ -]?up\b", "sign-ins marked for follow-up"),
    (rf"\bflagged {_RECORD_UNIT}\b", "flagged sign-ins"),
    (rf"\b(?:selected|highlighted|marked) {_RECORD_UNIT}\b", "the selected sign-ins"),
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
        re.compile(rf"(?:the )?{group}(?: accounts)? and (?:the )?(?:regular|standard|other) accounts"),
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
# A proposed restriction after "or" is the alternative to the full file,
# even when the first outcome mentioned is the one that could be added.
_OUTCOME_LIMIT = re.compile(rf"\bor (?:only|just) (?:the )?(?:(?P<success>{_SUCCESS})|{_FAILURE})\b")
_OUTCOME_SELECTION = re.compile(r"\b(?:which|what) (?:results?|outcomes?)\b")
# The unresolved inclusion of a cohort differs from an explicit choice to
# restrict the review to that cohort. Look for the inclusion cue and its object.
_INCLUSION_QUESTION = re.compile(
    r"\b(?:whether|if) (?:(?:to|(?:it|the (?:scope|review)) "
    r"(?:should|would|is meant to)|it\x27s meant to|(?:i|we)(?: should)?) include "
    r"(?P<object>[^.!?;,]+)|(?:those|they|these) (?:are|should be) (?:part of|in scope|included)\b|"
    r"(?:we are|we\x27re) counting (?:the )?(?P<outcome>[^.!?;,]+)|"
    r"(?P<member>[^.!?;,]{1,40}) belong(?:s)? in (?:it|the review|the scope)\b)"
)
# Scope can settle *which records*, never *whether to review*. Match
# the choice at the uncertainty cue so a later selection cannot stand in
# for permission. "I haven't decided yet" by itself stays on hold.
_SELECTION = re.compile(
    r"(?:(?:using )?(?:just |only )?(?:one |a |the )?(?:past |short )?(?:two )?"
    r"(?:side|shifts?|handoffs?|aliases|alias|offices?|locations?|computers?|accounts?|groups?|devices?|"
    rf"(?:morning|afternoon|evening|night) {_RECORD}|"
    r"hours?|days?|date|cutoffs?|period|time range|(?:failed|successful) (?:and|or)|kiosk|browser|privileged|"
    rf"that includes? {_RECORD}|"
    r"that and|one they meant|it was|(?:sign[ -]?in|log[ -]?in)s? they meant)|"
    r"i meant (?:this|that) one|that means (?:just|only)|"
    r"(?:that(?:'s)? (?:meant to|should|is meant to)|it should) (?:include|limit|cover)|"
    r"the scope (?:ends|starts)|the [^.!?;,]{1,60} should (?:be the limit|include|be included)|"
    r"counting|(?:we're|we are) only (?:reviewing|checking)|"
    r"(?:to|(?:i|we) want you to|(?:you|i|we) should) "
    r"(?:include|exclude|leave out|limit|count|(?:review|check|look at|assess|use) "
    rf"(?:just|only|the (?:short|first|last)|failed|successful|admin|browser|privileged|{_RECORD} (?:before|after|from))))\b"
)
# A second decision about proceeding can follow a valid record selection.
# It remains unresolved even when the operator later selects the whole file.
_UNCERTAIN_AUTHORITY = re.compile(
    r"\b(?:at all|anyone|anything|permission|allowed|approval|consent|proceed|go ahead|"
    r"(?:and|or) (?:whether|if|(?:to )?(?:do (?:this|it)|run (?:this|it)|start the review)))\b"
)
_REFERENTIAL_INCLUSION = re.compile(rf"(?:them|those|these)(?: {_RECORD})?")
_INCLUSION_LIMIT = re.compile(r"\b(?:only|just|or)\b")
_EXCLUDED_COHORT = re.compile(
    r"\b(?:leave out|exclude|omit) (?:the )?(?:accounts?|users?) (?:from|on|in) (?:a|one|the) (?:team|group|cohort)\b"
)
_EVENT_MARKER = re.compile(r"\b(?:start(?:ing)? (?:at|from)|up to|stop(?:ping)? at) (?:a|the) (?:event )?marker\b")
_ACCOUNT_SCOPE = re.compile(
    r"\b(?:(?:choosing|selecting|picking) the|which|one|specific|other|all|my|our|first|last|that) (?:\w+ )?accounts?\b|"
    r"\b(?:account was singled out|accounts in|one of (?:the|these|those) accounts|"
    r"for (?:that|this) person|which (?:user |account )?alias|(?:two|several|multiple) aliases)\b"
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
    (r"\b(?:which|specific|one) (?:group|cohort|team)s?\b", "sign-ins for a particular group"),
    (r"\bcontractors?\b", "sign-ins for contractors"),
)
_TIME_WINDOW = re.compile(
    r"\b(?:last|past|previous) (?:(?:one|two|three|four|five|six|seven|eight|nine|ten|\d{1,2}) )?"
    r"(?:minutes?|hours?|days?|weeks?|months?)\b"
)
_SHIFT = r"(?:work )?shifts?"
_NO_SHIFT_SELECTED = re.compile(rf"\bno {_SHIFT} (?:is |was )?(?:selected|specified|chosen|assigned)\b")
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


# Match both alternatives in a choice. A whole-file option does not turn
# "between one account and waiting" into permission to review the file.
_OPTION_ACTION = re.compile(
    r"^(?:(?:to )?(?:use|review|check|include|cover|look only at)|using|reviewing|checking|including) "
)
_DAY_PART = r"(?:morning|afternoon|evening|night|overnight)"
_LIMITED_OPTION = re.compile(
    rf"(?:only |just )?{_DETERMINER}(?:{_DAY_PART}(?: {_RECORD_UNIT})?|"
    rf"(?:{_DAY_PART}|first|second|last) {_SHIFT}|weekend|(?:most recent|first|last) batch|"
    rf"(?:office|training) group|new (?:starters|hires)|(?:most )?recent {_RECORD_UNIT}|"
    rf"{_RECORD_UNIT} from the (?:first|second|other) (?:branch|office)|"
    rf"(?:one |a (?:single )?)(?:device|account|office|shift|group|location|{_RECORD_UNIT})|"
    rf"(?:{_ADMIN_GROUP}|service|standard) accounts?|accounts in the [\w -]{{1,32}}|"
    rf"(?:ones|{_RECORD_UNIT}) from the (?:handover|handoff|training days|[a-z]+ shift)|"
    rf"(?:kiosk|browser) (?:activity|{_RECORD_UNIT})|{_SUCCESS}|{_FAILURE}|"
    r"(?:failed|successful) ones|"
    r"(?:(?:over|across) the )?(?:first|last|whole|final|full) (?:day|week|month|hour)(?: in it)?|"
    rf"(?:first|last|final) day(?: {_EVIDENCE_SOURCE})?|"
    rf"(?:two|three|four|five|\d+) days around the (?:event|alert)|"
    rf"(?:handful of )?{_RECORD_UNIT} (?:i|we) (?:marked|selected)|"
    rf"{_TIME_WINDOW.pattern}|hours? {_TIME_RELATIVE.pattern})"
)
_COMPLETE_OPTION = re.compile(
    rf"(?:{_WHOLE_INPUT}|(?:all (?:accounts|devices|locations)|everybody|everyone|the full span)(?: {_EVIDENCE_SOURCE})?)"
)
_PRIOR_SUBSET = re.compile(
    rf"\b(?:the (?:top|first|last) (?:page|{_RECORD_UNIT})|(?:this|that|a) (?:cohort|group|account))\b"
)
_TIME_SUBSET = re.compile(rf"\b(?:morning|afternoon|evening|night) {_RECORD_UNIT}\b")
_PRECEDING_CHOICE = re.compile(
    r"\b(?:should (?:this|the review) (?:cover|use)|(?:can we|is it possible to) choose between) ([^.!?;]{1,160})\? $"
)
_MEMBERSHIP = re.compile(r"^(?:we(?:'re| are) including|the review (?:includes|covers)) ")
# The subject of an elliptical choice is shared by both alternatives.
_SHARED_SELECTION = re.compile(
    rf"to use the {_RECORD_UNIT} (?:before or after|after or before) the (?:handoff|handover)|"
    rf"which of the (?:two|three) (?:groups|shifts|accounts) {_EVIDENCE_SOURCE} to (?:include|review|check)"
)
_MEMBER_SELECTION = re.compile(
    r"the (?:earlier|later|first|second) (?:location|device|account|shift) should be in the review(?: too)?|"
    r"the (?:people|users) (?:joining|working) remotely are part of (?:the|this) review|"
    r"the (?:older|newer|first|last) part of the (?:file|export) counts for (?:this|the) (?:request|review)"
)
_OPEN_INCLUSION = re.compile(
    r"\b(?:the |an? )?(?:open|unresolved|remaining) (?:question|decision|issue) "
    r"(?:is |of )?whether (?:the |this |our )?(?:review |check |assessment )?"
    r"(?:includes?|covers?|to (?:include|cover))\b"
)
_OPEN_SELECTION = re.compile(
    rf"(?:which|what) (?:(?:kind|type) of )?(?:{_RECORD_UNIT}|application|cutoffs?|period|dates?|times?|"
    r"results?|outcomes?|side|shifts?|handoffs?|alias(?:es)?|offices?|locations?|computers?|accounts?|"
    rf"groups?|devices?|hours?|days?|one(?: it was)?|team(?:'s {_RECORD})?)"
    r"(?: to (?:use|check|assess|include|review|look at)| they meant| we picked)?"
)

# The missing object of an affirmative review request can block its scope
# without withholding permission for every review. Keep the exception bounded
# to the descriptive clause, so a separate refusal still wins.
_UNSPECIFIED_RECORD = re.compile(
    rf"\b(?:a|one|the|that) {_RECORD_UNIT} (?:but )?"
    r"(?:doesn'?t|does not|don'?t|do not) (?:say|name|specify) which\b"
)
_MISSING_REFERENCE = re.compile(
    r"\b(?:i|we) (?:don't|do not) have the (?:list|time (?:the )?(?:break|shift|meeting) (?:started|ended))(?=[.!?;]|$)"
)
# A quoted cutoff in a description of the assignment needs a time choice.
# Never strip a direct instruction to stop, or any separate cancellation.
_REPORTED_CUTOFF = re.compile(
    r"\b(?:one|a|the) (?:note|request|instruction) says to stop at (?:the )?(?:shift change|handoff|handover)(?=[,.!?;]|$)"
)
# References to unavailable material and delivery deadlines leave the
# original scope question open. These cues only affect the guidance.
_INDIRECT_REPLY = re.compile(
    r"\b(?:(?:in|from) (?:the |our |my )?(?:[\w']+ )?(?:notes?|handover|handoff|discussion|meeting)|"
    r"(?:notes?|report|answer|results?) by \w+)\b"
)
# A full-file request may be qualified by a choice that has yet to be
# made. Match the decision together with its time object. Only this span
# may be settled by a whole-export reply, never a separate wait or veto.
_TIME_CHOICE = r"(?:(?:start|end) (?:date|time)|dates?|(?:time|date) (?:range|window)|window|cutoff|(?:review )?period)"
_TIME_DECISION = r"(?:confirmed|chosen|selected|decided|agreed|settled|set|specified|finali[sz]ed)"
_UNDECIDED_WINDOW = re.compile(
    r"\b(?:(?:(?:i|we) )?(?:still )?(?:have to|need to|must|have yet to) "
    r"(?:confirm|choose|pick|select|decide(?: on)?|settle(?: on)?|set|specify|finali[sz]e) "
    rf"(?:(?:the|our|my|a) )?{_TIME_CHOICE}|"
    rf"{_TIME_CHOICE} (?:(?:is|are|remains?) (?:still )?(?:tbd|pending|undecided|unconfirmed|unsettled|unspecified)|"
    rf"(?:still )?(?:is|are|needs?|has|have) (?:still )?to be {_TIME_DECISION}|"
    rf"(?:has|have)(?:n'?t| not) (?:yet )?been {_TIME_DECISION}))\b"
)
_MISSING_SCOPE = re.compile(
    rf"{_UNDECIDED_WINDOW.pattern}|"
    rf"{_MISSING_REFERENCE.pattern}|{_REPORTED_CUTOFF.pattern}|"
    r"\b(?:(?:the (?:notes?|handoff|instructions?|request)|they) "
    r"(?:don'?t|doesn'?t|do not|does not) (?:say|name|specify) "
    r"(?:which|who|what|where|if (?:we are|we're) counting)\b|"
    r"(?:i|we) (?:don'?t|do not) have the (?:cutoff|cut line|boundary|time range)\b|"
    r"(?:i|we) (?:don'?t|do not) know (?:(?:its|the) (?:row|record|event) (?:number|reference)|when that was)\b|"
    r"(?:place|location|site) (?:i|we) (?:don'?t|do not) (?:usually|typically) (?:use|work from)\b|"
    r"(?:someone|the person) who [^.!?;]{1,40} (?:didn't|did not) say whether "
    r"(?:it(?:'s| is| was)|the review (?:is|was))(?: supposed to)? cover\b|"
    r"(?:there is|there's) no decision on whether (?:to|we|i) include\b|"
    rf"(?:i|we) (?:was(?:n't| not)|were(?:n't| not)|haven't been|have not been) told which (?:specific )?{_RECORD_UNIT}\b|"
    rf"no timestamp for (?:that|the|this) {_RECORD_UNIT}(?=[.!;,]|$)|"
    r"(?:gives?|has|states?) no (?:start|end) time(?=[.!;,]|$)|"
    rf"(?:i|we) (?:don't|do not) have the {_RECORD_UNIT} handy\b|"
    rf"{_UNSPECIFIED_RECORD.pattern})"
)
_UNSET_OBJECTIVE = re.compile(
    r"\b(?:i|we) (?:haven't|have not) told you what (?:the (?:review|assessment|determination)|it) needs to cover\b"
)
_SCOPE_ALTERNATIVE = re.compile(
    rf"\bunless {_DETERMINER}{_COMPLETE} {_FILE} is what (?:i|we) should be reviewing(?=[.!?]|$)"
)
_SCOPE_TIME_CONTEXT = re.compile(r"\b(?:(?:before|after) (?:a|the) (?:shift )?handoff|which handoff)\b")
_SCOPED_REVIEW = re.compile(
    rf"^(?:from (?:this|the) {_FILE},? )?(?:{_OPERATOR_INTENT} (?:this|the) {_FILE} "
    rf"(?:checked|reviewed) for {_ASSESS.pattern}|{_OPERATOR_INTENT} a read on|(?:please )?"
    rf"(?:{_VOICE}|can we )?(?:check|review|assess|go (?:over|through)|"
    r"(?:take a look |have a look |look )(?:over|across|at|through|for)|quick check on)) "
    rf"[^.!?;]{{0,80}}{_SIGNIN.pattern}"
)
_REVIEW_CHECK = re.compile(rf"^for (?:the|this) {_SIGNIN.pattern} review, [^.!?;]+[.!?] can you check\?$")
# An outstanding choice can appear in a second sentence after an
# apparently complete instruction. A question about which findings look
# unusual has no selection dimension and should still receive a verdict.
_SCOPE_DIMENSION = re.compile(
    r"\b(?:which|what) (?:dates?|days?|weeks?|months?|years?|hours?|periods?|shifts?|"
    r"teams?|departments?|divisions?|groups?|regions?|sites?|locations?|offices?|"
    r"devices?|accounts?|users?|branches|branch)\b"
)
# Keep the exception to "ask" narrow. A request for a known record
# dimension is a scope question. "Ask what the owner thinks" still needs
# a decision, even if the operator later says "the whole file".
_ASK_DIMENSION = re.compile(
    rf"\bask (?:me |us )?{_SCOPE_DIMENSION.pattern}(?:'s {_RECORD_UNIT}| range)?"
    r"(?: to (?:use|review|check|cover|include))?(?: first)?[.!?]?$"
)
_SCOPE_INSTRUCTIONS = re.compile(
    r"\b(?:one (?:team|account)|that account|newer (?:rows|entries|records)|"
    r"(?:time range|cutoff|window) (?:is|was) (?:blank|missing|unset))\b"
)


@dataclass(frozen=True)
class _Scope:
    """A safe prompt fragment and any narrow replies that settle this choice."""

    alternative: str
    dimension_answer: re.Pattern[str] | None = None
    partition_answer: re.Pattern[str] | None = None


def _normalize(text: str) -> str:
    """Decline long input as a whole instead of truncating a possible qualification."""
    return " ".join(text.casefold().replace("’", "'").replace("‘", "'").split()) if len(text) <= 2000 else ""


def _different_assessment(query: str) -> bool:
    """Reject verdicts about something else even if a sign-in file is mentioned."""
    for match in _FINDING_SUBJECT.finditer(query):
        if not _EVIDENCE_SUBJECT.search((match["before"] or match["question"] or match["after"]).strip()):
            return True
    for sentence in _SENTENCE.split(query):
        reviewed_signins = False
        for part in _CLAUSE.split(sentence):
            clause = part.strip()
            if (
                _INFORMAL_VERDICT.search(clause)
                and not _ACTIVITY_SUBJECT.search(clause)
                and not (reviewed_signins and _ANAPHORIC_VERDICT.fullmatch(clause))
            ):
                return True
            reviewed_signins = bool(_REVIEWED_RECORDS.fullmatch(clause))
    return bool(_OTHER_VERDICT.search(query)) or any(
        not _ACTIVITY_TERMS.fullmatch(target["target"]) for target in _ASSESSMENT_TARGET.finditer(query)
    )


def _requests_assessment(query: str, request: re.Pattern[str] = _REQUEST) -> bool:
    """Find a requested verdict, allowing a neighboring clause to name the evidence."""
    # A clock abbreviation can separate the records from the verdict
    # adjective. Preserve the original time limit for scope detection.
    query = re.sub(rf"\b(\d{{1,2}}) ([ap])\.m\. (?={_CONCERN_ADJECTIVE}\b)", r"\1 \2m ", query)
    if request is _REQUEST and (
        _VERDICT_QUESTION.match(query) or _BATCH_QUESTION.search(query) or _FULL_REVIEW_INTENT.fullmatch(query)
    ):
        return True
    named_concern = False
    query = _COVERAGE_CONTEXT.sub("", query)
    query = re.sub(r", (?:taken (?:together|as a group)|as a group|as a whole),", "", _REVIEW_CONTEXT.sub("", query))
    previous_sentence = ""
    for sentence in _SENTENCE.split(query):
        if (
            request is _REQUEST
            and _STANDOUT_GOAL.fullmatch(previous_sentence)
            and _FOLLOW_FINDINGS_GOAL.fullmatch(sentence)
        ):
            return True
        reviewed_signins = False
        supplied_signins = bool(_EXPORTED_SIGNINS.fullmatch(previous_sentence))
        previous_sentence = sentence
        if (
            request is _REQUEST
            and _SIGNIN.search(sentence)
            and (
                _DOCUMENT_REVIEW.fullmatch(sentence) or _FOLLOWUP_REVIEW.fullmatch(_SOURCE_REFERENCE.sub("", sentence))
            )
        ):
            return True
        if request is _REQUEST and sentence.endswith("?") and _EVIDENCE_QUESTION.match(sentence):
            return True
        for part in _CLAUSE.split(sentence):
            clause = part.strip()
            if not clause:
                continue
            if request.search(clause) and (_ASSESS.search(clause) or _ACTIVITY_QUESTION.search(clause)):
                return True
            if request is _REQUEST:
                if (
                    _SIGNIN_FINDING_QUESTION.fullmatch(clause)
                    or (
                        reviewed_signins
                        and (_REPORTED_FINDING.fullmatch(clause) or _ANAPHORIC_VERDICT.fullmatch(clause))
                    )
                    or (named_concern and _PLAIN_REVIEW.fullmatch(_SOURCE_REFERENCE.sub("", clause)))
                ):
                    return True
                reviewed_signins = bool(
                    _REVIEWED_RECORDS.fullmatch(clause)
                    or (supplied_signins and _CONTEXTUAL_ACTIVITY_REVIEW.fullmatch(clause))
                )
            named_concern = bool(_CONCERN.search(clause))
    return False


def _time_detail(selection: str, unresolved: bool) -> str | None:
    """Describe known windows using only bounded vocabulary from the question."""
    if _REPORTED_CUTOFF.search(selection) or _UNDECIDED_WINDOW.search(selection):
        return "a specific time range"
    if _SHIFT_SELECTION.search(selection):
        return "sign-ins during a specific shift"
    if unresolved and re.search(r"\bbefore and after (?:a|the) (?:password )?reset\b", selection):
        return "sign-ins from one side of the password reset"
    if re.search(rf"\b{_OUTSIDE_HOURS}\b", selection):
        return "sign-ins outside working hours"
    explicit = re.search(
        rf"\b(?:{_WORK_HOURS}|weekend|weekday|latest day|earliest day|"
        r"halfway(?: through)?)\b",
        _CHOOSE_BETWEEN.sub("", selection),
    )
    if explicit:
        if explicit[0].startswith("halfway"):
            return "sign-ins starting halfway through the export"
        article = "" if explicit[0].endswith("hours") else "the "
        return f"sign-ins during {article}{explicit[0]}"
    if _EVENT_MARKER.search(selection):
        return "sign-ins bounded by a specific event marker"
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
            r"\b(?:dates?|period|stretch|cutoff|marker|time (?:range|window)|(?:which|what) (?:days?|dates?|hours?|weeks?|months?|years?)|newer (?:rows|entries|records))\b",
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
    cohorts = [entry for entry in _ACCOUNT_PARTITIONS if entry[0].search(selection)]
    if not target or len(cohorts) != 1:
        return None
    group, combined, answer = cohorts[0]
    if _INCLUSION_LIMIT.search(target):
        # Both exclusive alternatives must concern the same account group.
        # Never turn an unrelated "only" restriction into an account choice.
        left, _, right = target.partition(" or ")
        for both, one in ((left, right), (right, left)):
            if combined.fullmatch(both) and re.fullmatch(rf"(?:only|just) {group.pattern}", one):
                return answer
        return None
    if group.search(target) or re.search(rf"\b{_ACCOUNT_REST}\b", target):
        return answer
    return None


# A dated file can span multiple days. Keep the date unless the operator
# explicitly includes other dates. This does not cover dated sign-ins.
_ALL_DATES = re.compile(
    r"\busing (?:everything|all (?:records|entries)) in (?:the|this) (?:file|export) "
    r"even if it (?:includes|contains) other (?:days|dates)(?=[.?!]|$)"
)
_DATED_FILE = re.compile(r"\b(?:yesterday|today)'s (?=(?:login|sign[ -]?in) (?:file|export)\b)")


def _scope_detail(query: str, *, allow_single: bool = False) -> _Scope | None:
    """Describe an unresolved boundary and identify unambiguous scope answers."""
    conditions = _COURTESY.sub("", _REVIEW_CONTEXT.sub("", _NO_FILTER.sub("", _ANSWER_SUFFIX.sub("", query))))
    conditions = re.sub(r"^(?:i|we) only (?:need|want) a (?:quick|short) (?:rundown|review|answer)[.] ", "", conditions)
    conditions = _ANSWER_CHOICES.sub("", _VERDICT_UNCERTAINTY.sub("", conditions))
    conditions = _OBSERVED_EVENT.sub(r"\1", conditions)
    selection = query
    if origin := _BATCH_ORIGIN.fullmatch(query):
        records = origin["copy"] or origin["ordered"]
        selection = f"{origin['action']} {records}{origin['verdict']}"
    selection = _REVIEW_CONTEXT.sub("", _FINDINGS_SUFFIX.sub("", selection))
    # A request to point out findings does not restrict the input. Remove
    # only the complete reporting phrase so separate "where" filters survive.
    selection = re.sub(rf"\b{_FINDING_LOCATION}(?=[.?!]|$)", "", selection)
    if _ALL_DATES.search(query):
        conditions = _ALL_DATES.sub("", conditions)
        selection = _DATED_FILE.sub("", _ALL_DATES.sub("", selection))
    selection = _INCLUSIVE.sub("", _COVERAGE_CONTEXT.sub("", selection))
    # "Every row in this history" covers the whole source. Require a
    # complete source name so "every row in the morning shift" stays limited.
    selection = re.sub(
        rf"\b({_ALL_RECORDS}) in (?:{_DETERMINER}{_SIGNIN_HISTORY}|the review)(?= for |[,.!?]|$)",
        r"\1",
        selection,
    )
    # Remove just the supplied source. Keep any trailing filter, including
    # a place without an explicit label such as "region".
    selection = _SOURCE_COVERAGE.sub("", selection)
    selection = _SOURCE_REFERENCE.sub("", selection)
    # "Logins that look unusual?" asks for a finding. Keep modifiers
    # such as "that came from a different location" as record selectors.
    selection = re.sub(
        rf"\b({_RECORD}) that (?:look|seem|appear) (?:{_CONCERN_ADJECTIVE}|atypical|out of place)(?:, wherever they occur)?(?=[.?!]|$)",
        r"\1",
        selection,
    )
    selection = re.sub(
        rf"\b({_RECORD}) that (?:stand out|looked different from what you(?:'d| would) expect)"
        rf"(?: (?:i|we) (?:provided|supplied|attached))?(?=[.?!]|$)",
        r"\1",
        selection,
    )
    selection = re.sub(rf"\b(all (?:the )?{_RECORD}) that are there(?=[.?!]|$)", r"\1", selection)
    if _WHOLE_SCOPE.search(query):
        selection = _SHIFT_SOURCE.sub("", selection)
        selection = " ".join(part for part in _SENTENCE.split(selection) if not _NOUN_CONTEXT.fullmatch(part))
    # Category words give specificity to a question when scope is uncertain.
    # Direct device, location and result selectors need no uncertainty cue.
    record_selector = bool(
        _RECORD_SCOPE.search(selection)
        or _POPULATION.search(selection)
        or any(not _SOURCE_DESCRIPTION.fullmatch(m["description"]) for m in _COUNTED_RECORDS.finditer(selection))
        or (not allow_single and _SINGLE_SCOPE.search(query))
    )
    unresolved = bool(
        record_selector
        or _LIMITED_SCOPE.search(_ASSESSMENT_IF.sub("", conditions))
        or _UNCERTAIN_SCOPE.search(query)
        or re.search(r"\bneed to (?:pick|choose|select|decide)\b", selection)
        or _MISSING_SCOPE.search(query)
        or _INCLUSION_QUESTION.search(query)
        or _OPEN_INCLUSION.search(query)
        or _SCOPE_DIMENSION.search(selection)
        or _SCOPE_INSTRUCTIONS.search(selection)
        or _CHOOSE_BETWEEN.search(selection)
    )
    cohort = next(((pattern, label) for pattern, label in _SCOPE_TOPICS if re.search(pattern, selection)), None)
    inclusion = _INCLUSION_QUESTION.search(query)
    target = (inclusion["object"] or inclusion["outcome"] or inclusion["member"]) if inclusion else None
    refers_to_cohort = bool(inclusion and (target is None or _REFERENTIAL_INCLUSION.fullmatch(target)))
    if _EXCLUDED_COHORT.search(selection):
        return _Scope("or exclude sign-ins for a particular group")
    topics = sorted(
        (match.start(), pattern, label) for pattern, label in _DIRECT_TOPICS if (match := re.search(pattern, selection))
    )
    if limit := _OUTCOME_LIMIT.search(selection):
        return _Scope("or only successful sign-ins" if limit["success"] else "or only failed sign-ins")
    if (
        unresolved
        and _OUTCOME_PAIR.search(selection)
        and (_OUTCOME_SELECTION.search(selection) or _CHOOSE_BETWEEN.search(selection))
    ):
        return _Scope("only successful sign-ins or only failed sign-ins")
    if topics:
        # In an additive comparison the first outcome may be the one
        # under consideration for inclusion, not the proposed restriction.
        if (
            re.search(r"\b(?:as well as|in addition to)\b", selection)
            and re.search(rf"\b{_SUCCESS}\b", selection)
            and re.search(rf"\b(?:{_FAILURE}|unsuccessful)\b", selection)
        ):
            return _Scope(_RECORD_ALTERNATIVE)
        _, pattern, label = topics[0]
        if label == "remote sign-ins" and cohort and "remote" in cohort[1]:
            label = cohort[1]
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
        if (
            time == "a specific time range"
            and _INCIDENTAL_TIME.search(selection)
            and not _time_detail(_INCIDENTAL_TIME.sub("", selection), unresolved)
        ):
            return _Scope(_RECORD_ALTERNATIVE, dimension)
        return _Scope(f"or only {time}", dimension)
    if unresolved:
        if cohort:
            pattern, label = cohort
            if target and re.search(pattern, target) and not _INCLUSION_LIMIT.search(target):
                return _Scope(f"or exclude {label}")
            return _Scope(f"or only {label}")
        return _Scope(_RECORD_ALTERNATIVE)
    # A timing restriction still matters when it contains a choice idiom.
    if _TIME_SCOPE.search(selection):
        return _Scope("or only a specific time range")
    return None


def _record_pair(phrase: str, context: str, *, weighing: bool) -> bool:
    """Require two record options, including at least one restricted selection."""

    def option(text: str) -> str | None:
        obj = _OPTION_ACTION.sub("", text)
        if _COMPLETE_OPTION.fullmatch(obj):
            return "whole"
        if _LIMITED_OPTION.fullmatch(obj) or (obj == "that" and _PRIOR_SUBSET.search(context)):
            return "subset"
        return None

    for join in re.finditer(r" against " if weighing else r",? (?:and|or) ", phrase):
        left = option(phrase[: join.start()])
        right = option(phrase[join.end() :].removeprefix("maybe ").removesuffix(" too"))
        if left and right and "subset" in (left, right):
            return True
    return False


def _record_choice(query: str, uncertain: re.Match[str]) -> bool:
    """Keep an undecided review on hold even after a whole-file answer."""
    phrase = _SENTENCE.split(query[uncertain.end() :], maxsplit=1)[0].strip(" .!?;")
    if _UNCERTAIN_AUTHORITY.search(phrase):
        return False
    phrase = phrase.removeprefix("is whether ")
    if uncertain[0].endswith(" which"):
        if not phrase:
            return bool(re.search(r"\bor\b", query[: uncertain.start()]))
        phrase = f"which {phrase}"
    phrase = phrase.removeprefix("on ").removeprefix("about ").removeprefix("whether ").removeprefix("if ")
    context = query[: uncertain.start()]
    if uncertain[0].endswith("we agreed"):
        # Recalling a choice of records cannot stand in for agreement to proceed.
        return _record_pair(phrase, context, weighing=False)
    # A trailing "haven't picked" can refer back to a question about
    # records. Require both options in the immediately preceding question.
    if uncertain[0].endswith("picked") and phrase in ("", "yet", "one", "one yet"):
        choice = _PRECEDING_CHOICE.search(context)
        return bool(choice and _record_pair(choice[1], context[: choice.start()], weighing=False))
    if not phrase and uncertain[0].endswith(("decide", "deciding")):
        # "I can't decide" refers to an immediately preceding pair of
        # records only if the complete alternatives describe selections.
        previous = _SENTENCE.split(context.rstrip())[-1].rstrip(".!?;")
        options = previous.rsplit(", either ", 1)[-1].removeprefix("either ")
        return _record_pair(options, "", weighing=False)
    if phrase == "how far back to go":
        return bool(re.search(r"\b(?:recent|earlier|later) (?:part|portion|section) of\b", context))
    if phrase == "which one":
        return bool(re.search(rf"\b{_GROUP_CHOICE}[.?!;]?\s*$", context))
    if phrase == "to cover the rest":
        return bool(_TIME_SUBSET.search(context))
    if _MEMBER_SELECTION.fullmatch(phrase) or _SHARED_SELECTION.fullmatch(phrase):
        return True
    if inclusion := _MEMBERSHIP.match(phrase):
        return bool(_LIMITED_OPTION.fullmatch(phrase[inclusion.end() :]))
    if _OPTION_ACTION.match(phrase) or phrase.startswith(("we want ", "i want ")):
        # Require both alternatives to describe records. "We want to
        # proceed" concerns permission even when a file was supplied.
        options = phrase.removeprefix("we want ").removeprefix("i want ")
        if _record_pair(options, context, weighing=False):
            return True
    weighing = uncertain[0].endswith("weighing")
    if weighing or uncertain[0].endswith("between") or phrase.startswith("between "):
        return _record_pair(phrase.removeprefix("between "), context, weighing=weighing)
    if phrase.startswith(("what ", "which ")):
        return bool(_OPEN_SELECTION.fullmatch(phrase))
    return bool(_SELECTION.match(phrase) or _INCLUSION_QUESTION.match(f"whether {phrase}"))


def _limited_permission(instruction: str) -> bool:
    """Keep a grant for a subset separate from an independent record preference."""
    for sentence in _SENTENCE.split(instruction):
        if not _ACCESS_TERMS.search(sentence):
            continue
        boundary = _PREFERENCE_AFTER_GRANT.search(sentence)
        clauses = (sentence[: boundary.end()], sentence[boundary.end() :]) if boundary else (sentence,)
        for clause in clauses:
            terms = _OBSERVED_ACCESS.sub(" ", clause)
            if _ACCESS_TERMS.search(terms) and (_LIMITED_GRANT.search(clause) or _scope_detail(clause)):
                return True
    return False


def _blocked(query: str, assessment: bool) -> bool:
    """A refusal, hypothetical or competing directive prevents this workflow."""
    decision = _FINDINGS_SUFFIX.sub("", _ANSWER_SUFFIX.sub("", query)) if assessment else query
    decision = _NO_FILTER.sub("", _UNFAMILIAR_SIGNIN.sub("", decision))
    decision = re.sub(r"\bgive (?:us|me|you) pause\b", "", decision)
    if any(not _record_choice(decision, match) for match in _UNCERTAIN_SCOPE.finditer(decision)):
        return True
    # A description of an incomplete attempt does not refuse a review.
    decision = re.sub(
        r"\b(attempts?|sign[ -]?ins?|log[ -]?ins?) that never (?:finished|completed|succeeded)\b", r"\1", decision
    )
    # Mentioning a count while describing an undecided scope does not
    # request a count. Leave a separate instruction to count intact.
    decision = _UNCERTAIN_COUNT.sub(r"\1", decision)
    decision = _UNCERTAIN_SCOPE.sub("", _VERDICT_UNCERTAINTY.sub("", decision))
    # An empty time selection is a scope question. Keep other refusals.
    decision = _NO_SHIFT_SELECTED.sub("", _MISSING_SCOPE.sub("", _UNSET_OBJECTIVE.sub("", decision)))
    instruction = _REVIEW_BACKGROUND.sub("", query)
    return bool(
        not query
        or _WITHDRAWAL.search(decision)
        or _DECLINED.search(decision)
        or _DIFFERENT_TASK.search(_LIST_NOUN.sub("", decision))
        or _DATA_QUALITY.search(decision)
        or _LIVE_ACTION.search(query)
        or _HYPOTHETICAL.search(query)
        or _EXAMPLE_REQUEST.search(instruction)
        or _POSTPONED_REVIEW.search(instruction)
        or _EXCLUDED_RECORDS.search(query)
        or _competing_period_limit(query)
        or _limited_permission(instruction)
        or _PENDING_PERMISSION.search(_DIRECT_ASSESSMENT.sub(" ", _ASK_DIMENSION.sub("", instruction)))
        or _DISCUSS_REQUEST.search(_ADDITIONAL_ADVICE.sub("", instruction) if assessment else instruction)
    )


@dataclass(frozen=True)
class _Request:
    """Keep the user's goal, any veto and outstanding record choice independent."""

    query: str
    assessment: bool
    signin: bool
    blocked: bool
    scope: _Scope | None
    other_goal: bool
    guidance_only: bool = False


# A description and a request for guidance can occupy separate sentences.
# Match the complete input. A third clause might be a veto, a record limit
# or a different goal. These expressions can only invite a question.
_SIGNIN_NOUN = r"(?:sign[ -]?in|log[ -]?in)"
_HELP_RECORDS = (
    rf"(?:(?:a copy of )?(?:(?:my|our|these|the|this|a) )?(?:attached |supplied )?"
    rf"(?:{_SIGNIN_NOUN} (?:export|file|log|records|download|report|list)|"
    rf"(?:file of )?{_SIGNIN_NOUN}s(?: (?:i|we) exported)?))"
)
_HELP_CONTEXT = (
    rf"(?:(?:(?:i(?:'ve| have)?|we(?:'ve| have)?) (?:attached|shared|uploaded|included)|"
    rf"(?:i|we) have|here(?:'s| is| are)|this is|these are) {_HELP_RECORDS}|"
    rf"{_HELP_RECORDS} (?:is|are) (?:attached|included)|"
    rf"(?:this|the) (?:export|file) (?:has|contains) (?:all )?{_HELP_RECORDS})"
)
_HELP_VOICE = r"(?:(?:can|could|would|will) you |please )"
_HELP_ACTION = r"(?:help(?: (?:me|us))?|(?:give|lend)(?: (?:me|us))? a hand)"
_HELP_NEED = r"(?:could use|need) (?:a hand|(?:some )?(?:guidance|help))"
_HELP_REFERENCE = r"(?:it|this|that|these|them)"
_HELP_WITH_EXPORT = re.compile(
    rf"(?:{_HELP_CONTEXT}(?:[.!?,] |,? and | - )"
    rf"(?:{_HELP_VOICE}{_HELP_ACTION}(?: with {_HELP_REFERENCE})?|"
    rf"(?:(?:i|we) )?{_HELP_NEED}(?: on what to do with {_HELP_REFERENCE})?|"
    rf"{_HELP_VOICE}make sense of {_HELP_REFERENCE}(?: for (?:me|us))?(?: somehow)?|"
    rf"what should (?:i|we) (?:look at|do with {_HELP_REFERENCE})|where should (?:i|we) start)|"
    rf"(?:(?:i|we) {_HELP_NEED} with |{_HELP_VOICE}{_HELP_ACTION} with |"
    rf"what can you tell (?:me|us) about |{_HELP_VOICE}(?:help (?:me|us) make sense of |"
    rf"walk (?:me|us) through )){_HELP_RECORDS}|"
    rf"{_HELP_VOICE}sort {_HELP_RECORDS} out(?: for (?:me|us))?)[.?!]?"
)


# Treat only a complete, closed record-choice question as a selection.
# In particular, never consume an unknown name, an access condition, or
# arbitrary trailing text as part of the second option.
_BEFORE_OPEN = r"before (?:opening|you open)(?: it| the (?:export|file))?"
_DECISION = (
    r"i (?:have not (?:chosen|decided|settled it|made that choice)|am (?:undecided|unsure which)|have yet to choose)"
)
_CHOICE_REASON = rf"(?:(?:[;,.] (?:since |as )?| because ){_DECISION})?[.!?]?$"
_RECORD_OPTIONS = r"(?P<pair>[^;,.!?]{1,150}?)"
_CHOICE_REQUEST = re.compile(
    rf"[.!?,;] (?:but )?(?:{_BEFORE_OPEN},? )?(?:first )?ask(?:ing)?(?: me| us)?(?: first| {_BEFORE_OPEN})? "
    r"(?:(?:whether|if) (?:(?:i|we) (?:mean|want|intend)|to (?:use|include|cover)|the scope is)|to choose(?: between)?) "
    rf"{_RECORD_OPTIONS}(?: {_BEFORE_OPEN})?{_CHOICE_REASON}"
)
_SCOPE_QUESTION = re.compile(
    rf"[.!?,;] (?:but )?ask(?: me)? which scope i (?:mean|intend|want) {_BEFORE_OPEN}: "
    rf"{_RECORD_OPTIONS}{_CHOICE_REASON}"
)
_CHOICE_BEFORE_REQUEST = re.compile(
    r"[.!?,;] (?:but )?(?:i (?:am (?:still )?(?:(?:choosing|undecided) between|deciding whether you should use)|"
    r"have not (?:chosen between|settled on|decided whether that means)|have yet to choose)|"
    r"(?:i )?cannot decide between|with either|the scope (?:is undecided between|(?:could|might) be)|the options are) "
    rf"{_RECORD_OPTIONS}(?:, so |[.;] )ask(?: me| us)?(?: which| about (?:scope|that choice))? "
    rf"{_BEFORE_OPEN}{_CHOICE_REASON}"
)
_LEADING_CHOICE = re.compile(
    rf"{_BEFORE_OPEN},? ask(?: me)? whether i (?:want|intend|mean) {_RECORD_OPTIONS} "
    rf"for my (?P<goal>{_ASSESSMENT_OF}){_CHOICE_REASON}"
)
_WHOLE_CHOICE = re.compile(rf"(?:{_WHOLE}|{_ENTIRE_SOURCE}|the whole thing)")
_PERIOD_CHOICE = re.compile(
    rf"(?:only |just )?(?:the )?(?:(?:{_DAY_PART}|weekends?|weekdays?|(?:yesterday|today)'s)"
    rf"(?: (?:{_RECORD_UNIT}|ones|subset|shift))?|(?:those|{_RECORD_UNIT}) from "
    rf"(?:the )?(?:{_DAY_PART}|weekend|today|yesterday)|(?:first|last|earliest|latest|most recent) day)"
)


# A preference can leave a choice open. Both options must name records.
# Keep these clauses closed so "whether to share" or "once approved" can
# never be consumed as part of the choice.
# These are labels, not timestamps to filter on. Compare both endpoints and
# the explicit zone. Never infer a zone, shift a time or apply a preferred range.
_CLOCK = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]"
_CLOCK_RANGE = rf"{_CLOCK}(?: ?[-–] ?| to ){_CLOCK}(?: utc)?"
_PREFERRED_TIME = (
    rf"(?:{_WEEKDAY}|(?:this )?{_DAY_PART}|weekend|weekday|midday|noon|early hours|yesterday|today|"
    rf"(?:first|past|last) (?:hour|day|week)|{_CLOCK_RANGE})"
)
_PERIOD_LABEL = re.compile(rf"\b{_PREFERRED_TIME}\b")
_PREFERRED_RECORDS = rf"(?:the )?{_PREFERRED_TIME}(?:'s)?(?: (?:{_RECORD_UNIT}|window|slice|interval|period))?"
# Match a complete instruction independently of the surrounding preferences.
# A user can name the same period in a preference and a binding restriction.
_ONLY_PERIOD = re.compile(
    rf"(?:^|[.!?;,] )(?:(?:and|but) )?(?:please )?(?:(?:assess|check|review|use|include) (?:only|just)|"
    rf"(?:only|just) (?:assess|check|review|use|include)) {_PREFERRED_RECORDS}(?=[.!?;,]|$)"
)
_SOFTENER = r"(?:(?:slight|tentative|soft|mild|gentle) )?"
_PREFERENCE = re.compile(
    rf"(?:(?:(?:i(?:'d| would)? )?(?:slightly |tentatively |mildly |softly )?"
    rf"(?:prefer|favou?r|favou?ring|lean towards?|rather focus on)|i(?:'m| am) (?:inclined|leaning) towards?|"
    rf"my {_SOFTENER}preference is|(?:with|i have) a {_SOFTENER}preference for) {_PREFERRED_RECORDS}|"
    rf"{_PREFERRED_RECORDS} (?:(?:is|are|would be) my (?:preference|first choice)|sounds? preferable|appeals? to me))"
    r"(?: without deciding| if possible| but (?:i )?have(?:n't| not) chosen)?"
)
_PREFERRED_REFERENCE = r"(?:those|them|that(?: day| period| slice)?)"
_FULL_ALTERNATIVE = (
    rf"(?:{_ALL_RECORDS}(?: (?:in|from) the {_FILE})?|all of (?:them|the {_FILE})|the {_COMPLETE} "
    rf"(?:(?:fictional|supplied|attached|local|sign[ -]?in) )?{_FILE})"
)
_CONSIDERING = r"(?:(?:i'm|i am) (?:still )?|still )"
_UNDECIDED = (
    rf"(?:{_CONSIDERING}(?:torn|choosing|deciding|undecided)|(?:i )?have(?:n't| not) (?:chosen|decided)) "
    rf"between {_PREFERRED_REFERENCE} and"
)
_ALTERNATIVE = re.compile(
    rf"(?:{_UNDECIDED} {_FULL_ALTERNATIVE}|"
    rf"{_CONSIDERING}undecided about (?:using|including) {_FULL_ALTERNATIVE}|"
    rf"(?:i )?have(?:n't| not) decided whether to (?:use|include|review) {_FULL_ALTERNATIVE}|"
    rf"{_FULL_ALTERNATIVE} is (?:(?:also|still) )?an option|"
    rf"i (?:may|might) want {_FULL_ALTERNATIVE}(?: assessed| reviewed)? instead|"
    rf"either {_PREFERRED_REFERENCE} or {_FULL_ALTERNATIVE} could be (?:assessed|reviewed)|"
    rf"{_CONSIDERING}considering {_FULL_ALTERNATIVE}(?: for the (?:assessment|review))?)[.!]?"
)
_NOT_DECIDED = r"i have(?:n't| not) (?:chosen|decided|settled)"
_PERIOD_OPTIONS = re.compile(
    rf"(?:{_CONSIDERING}(?:(?:torn|choosing|deciding|undecided) between|weighing|"
    rf"not sure whether to (?:use|include|cover))|i (?:still )?need to choose between|"
    rf"{_NOT_DECIDED} (?:between|on|whether (?:the scope is|you should (?:examine|review|use)))|"
    rf"the scope is (?:still )?undecided between|i am not yet decided between|"
    rf"should (?:we|the review|the assessment) (?:cover|include|use)|in either) {_RECORD_OPTIONS}"
)
_FULL_OPTION = re.compile(rf"(?:checking )?{_FULL_ALTERNATIVE}")
_TIME_OPTION = re.compile(rf"(?:checking )?(?:only |just )?{_PREFERRED_RECORDS}")
# "Access" also denotes permission. Recognize only a complete question
# about observed activity, and only alongside a separate record choice.
_NAMED_ACCOUNT = r"(?:this|the|my) (?:(?:fictional|made-up|sample) )?account"
_ACCOUNT_ACTIVITY = rf"(?:{_NAMED_ACCOUNT}(?:'s)? access|the access (?:to|(?:recorded|shown) for) {_NAMED_ACCOUNT})"
_ACCESS_PREDICATE = (
    r"(?:does|did|(?:could|would) you say|(?:please )?"
    r"(?:judge|assess|check|i'm curious|(?:could|would) you tell me) "
    rf"(?:if|whether)) {_ACCOUNT_ACTIVITY} (?:looks?|seems?|appears?|is|was)"
)
_ACCESS_QUESTION = re.compile(
    rf"(?:(?:{_ACCESS_PREDICATE}|is {_ACCOUNT_ACTIVITY}) "
    rf"(?:{_FINDING_PAIR}|{_CONCERN_ADJECTIVE}|out of the ordinary)(?: across the export)?|"
    rf"for {_ACCOUNT_ACTIVITY}, (?:judge (?:if|whether) {_PAIRED_VERDICT}|"
    rf"check for (?:{_CONCERN_ADJECTIVE}|{_FINDING_PAIR}) {_VERDICT_RECORDS}))"
)

# A named assessment must identify both the requested finding and its
# subject. These forms can ask about scope but cannot authorize a file read.
_ACTIVITY_RECORDS = rf"(?:(?:the|these) )?(?:supplied )?(?:fictional )?{_SIGNIN_NOUN}(?:s| activity)"
_RECORD_SOURCE = rf"(?:this|the|my) (?:supplied |attached |provided )?(?:fictional )?(?:local )?{_FILE}"
_NAMED_ASSESSMENT = re.compile(
    rf"(?:(?:please )?{_VOICE}?(?:(?:check|assess|review) {_ACTIVITY_RECORDS} for unusualness|"
    rf"look for unusualness in {_ACTIVITY_RECORDS}|"
    rf"(?:tell me|assess|check) (?:whether|if) {_VERDICT_RECORDS} (?:in|from) {_RECORD_SOURCE} "
    rf"(?:look|seem|are) {_CONCERN_ADJECTIVE})|"
    rf"{_OPERATOR_INTENT} an unusualness assessment of {_ACTIVITY_RECORDS}|"
    rf"{_ACTIVITY_RECORDS} needs? an unusualness assessment|"
    rf"the requested assessment is about {_CONCERN_ADJECTIVE} {_ACTIVITY_RECORDS})(?:, please)?"
)


def _paired_period(match: re.Match[str], whole: re.Pattern[str], period: re.Pattern[str]) -> str | None:
    """Extract the period from a two-option ``pair`` in either order.

    The caller supplies patterns for whole-file and time options. Exactly
    one connector (and, or, versus, against) must separate full matches.
    """
    pair = re.split(r" (?:and|or|versus|against) ", match["pair"])
    if len(pair) == 2:
        for source, subset in (pair, reversed(pair)):
            if whole.fullmatch(source) and period.fullmatch(subset):
                return subset
    return None


def _competing_period_limit(query: str) -> bool:
    """Keep a separate period limit binding even when the other wording is unfamiliar."""
    limit = _ONLY_PERIOD.search(query)
    if limit is None:
        return False
    # A directive to use only one period conflicts with an explicit
    # whole-file request even when no second period appears.
    if _WHOLE_SCOPE.search(query):
        return True
    # Check both sides without joining unrelated words into a new period.
    return bool(_PERIOD_LABEL.search(query, 0, limit.start()) or _PERIOD_LABEL.search(query, limit.end()))


def _period_label(clause: str) -> str | None:
    """Compare clock separators consistently while retaining any stated zone."""
    if label := _PERIOD_LABEL.search(clause):
        return re.sub(r" ?[-–] ?| to ", "-", label[0])
    return None


def _prefers_one_period(options: str, preference: str) -> bool:
    """A preference must refer to the period offered alongside the whole file."""
    choice = _PERIOD_OPTIONS.fullmatch(options)
    preference = preference.removeprefix("i haven't decided which, but ")
    if not choice or not _PREFERENCE.fullmatch(preference):
        return False
    period = _paired_period(choice, _FULL_OPTION, _TIME_OPTION)
    return bool(period and (label := _period_label(period)) and label == _period_label(preference))


def _preferred_period_objective(query: str) -> str | None:
    """Return the original objective only for a complete, undecided period preference."""
    parts = re.split(r"[.?!;] | (?=in either )|, (?:though|but) ", query, maxsplit=1)
    if len(parts) != 2:
        return None
    objective, choice = parts
    clauses = re.split(r", (?:(?:but|though|although|while|yet|and) )?|[.?!;] ", choice, maxsplit=1)
    if len(clauses) != 2:
        return None
    first, second = clauses
    second = second.removesuffix(".").removesuffix("!")
    preference_first = _PREFERENCE.fullmatch(first) and _ALTERNATIVE.fullmatch(second)
    if not preference_first and not _prefers_one_period(first, second):
        return None
    return objective


def _before_record_choice(query: str) -> str:
    """Separate a whole-file versus time selection from the original objective."""
    match = (
        _LEADING_CHOICE.fullmatch(query)
        or _CHOICE_REQUEST.search(query)
        or _SCOPE_QUESTION.search(query)
        or _CHOICE_BEFORE_REQUEST.search(query)
    )
    if match is None:
        objective = _preferred_period_objective(query)
        if objective is None:
            return query
        # Normalize only a complete observed-activity question. Keep any
        # permission clause in the objective for the original veto checks.
        if _ACCESS_QUESTION.fullmatch(objective) or _NAMED_ASSESSMENT.fullmatch(objective):
            return "do the sign-ins look unusual"
        return objective
    if not _paired_period(match, _WHOLE_CHOICE, _PERIOD_CHOICE):
        return query
    # A leading choice must retain the stated assessment after the options.
    if goal := match.groupdict().get("goal"):
        return f"for an {goal}"
    return query[: match.start()].rstrip()


def _interpret(text: str, *, allow_single: bool = False) -> _Request:
    """Classify the entire request before deciding whether a reply can help."""
    normalized = _normalize(text)
    guidance_only = bool(_HELP_WITH_EXPORT.fullmatch(normalized))
    reported_scope = [
        match
        for match in _REPORTED_SCOPE.finditer(normalized)
        if _QUOTED_RECORD_SELECTOR.fullmatch(match["quote"][1:-1])
    ]
    for match in reversed(reported_scope):
        normalized = normalized[: match.start()] + " " + normalized[match.end() :]
    # Only the reported selectors above have a defined interpretation.
    # Removing other quotations could discard a limit or a refusal. Require
    # a new request even if the surrounding words authorize the whole file.
    if _QUOTE_MARK.search(normalized):
        return _Request(normalized, assessment=False, signin=False, blocked=True, scope=None, other_goal=False)
    original = normalized.strip()
    query = original if allow_single else _before_record_choice(original)
    explicit_choice = query != original
    # A parenthesis inside a finding question is not an access condition.
    # Require both commas and the verb. Keep "if any <group>..." intact.
    query = re.sub(r"\b(sign[ -]?ins|log[ -]?ins|ones), if any, (?=(?:look|seem|appear) )", r"\1 ", query)
    query = re.sub(r"\bwhere, if anywhere, (?=you (?:see|notice|find) )", "whether ", query)
    query = re.sub(r"\bstand out, if any, (?=from )", "stand out ", query)
    comparison = not allow_single and bool(
        _DIRECT_COMPARISON.fullmatch(query) or (explicit_choice and _CHOICE_PURPOSE.fullmatch(query))
    )
    different_assessment = not comparison and _different_assessment(query)
    unset_objective = bool(_UNSET_OBJECTIVE.search(query))
    assessment = not (guidance_only or different_assessment or unset_objective) and (
        comparison or _requests_assessment(query, _SINGLE_REQUEST if allow_single else _REQUEST)
    )
    signin = bool(_SIGNIN.search(query))
    context = _VERDICT_QUESTION.sub("", _HANDOFF_CONTEXT.sub("", _REVIEW_CONTEXT.sub("", query)))
    if assessment and signin:
        context = re.sub(r"(?:^|(?<=[.!?] ))what do you (?:find|see|think)\?(?= |$)", "", context)
    context = _MISSING_SCOPE.sub("", _SCOPE_TIME_CONTEXT.sub("", context))
    context = re.sub(r"^the handoff (?:mentions|describes|notes) [^.!?;]+[.] ", "", context)
    # "Walk me through" and "a copy of my" do not select a time or subset
    # in a complete guidance request. Keep normal scope checks everywhere else.
    scope = (
        None
        if guidance_only or comparison
        else _scope_detail(_UNSET_OBJECTIVE.sub("", _HANDOFF_CONTEXT.sub("", query)), allow_single=allow_single)
    )
    # Answering one record question cannot settle a separate open
    # decision in the prefix (for example, "Should I assess ...?").
    if explicit_choice and (scope is not None or not (assessment and signin)):
        return _Request(original, assessment=False, signin=signin, blocked=True, scope=None, other_goal=False)
    if explicit_choice:
        scope = _Scope("or only a specific time range")
    elif reported_scope and scope is None:
        scope = _Scope(_RECORD_ALTERNATIVE)
    return _Request(
        query,
        assessment,
        signin,
        different_assessment or _blocked(query, assessment and signin),
        scope,
        bool(_OTHER_GOAL.search(context)),
        guidance_only,
    )


# A stated goal plus a genuine record choice can invite a question. A
# description alone cannot request a case or supply an inherited verdict.
_STATED_GOAL = re.compile(
    rf"\b(?:(?:a|an) {_CONCERN_ADJECTIVE}[ -]activity (?:check|review|assessment) would help|"
    rf"looking for {_CONCERN_ADJECTIVE} {_SIGNIN.pattern} is (?:the|our|my) goal|"
    rf"(?:we're doing a review of|the review is for) {_CONCERN_ADJECTIVE} (?:{_SIGNIN.pattern}|activity))\b"
)

# A request for help with the records can leave the objective unstated.
# Mentioning an attachment or describing a different task cannot do that.
_INTAKE_SUBJECT = re.compile(rf"(?:{_SIGNIN.pattern}|{_ACCOUNT.pattern}|\b(?:export|records?)\b)")
_ASK_FOR_HELP = re.compile(
    rf"^(?:please )?(?:{_VOICE}?(?:sort (?:that|this) out|"
    r"help (?:(?:me|us) )?(?:check|figure out) what (?:needs checking\b|"
    rf"(?:was|is) going on with (?:my |the )?{_ACCOUNT.pattern})|"
    r"(?:help (?:(?:me|us) )?(?:with|check|figure out)|make a determination (?:from|about|on)|"
    r"check|review|look over) "
    r"(?:(?:all|every|my|our|the|this|these|whole|complete|full|entire|supplied|attached|only) ){0,4}"
    rf"(?:(?:for )?{_CONCERN_ADJECTIVE} )?(?:{_RECORD}|{_ACCOUNT.pattern}|{_FILE})\b)|"
    r"(?:before i hand this over, )?what (?:can (?:you|we) (?:make|do)|should i (?:do|be looking for))|"
    r"which records (?:explain|should i check)|how should i hand |"
    r"i (?:need something about |have an? [a-z]+ (?:sign[ -]?in|log[ -]?in) alert\b)|do these (?:sign[ -]?ins|log[ -]?ins) look )"
)


def _can_clarify(request: _Request) -> bool:
    """Require an initial request before a reply can narrow or expand it."""
    if request.blocked:
        return False
    if request.signin and (
        request.guidance_only or request.assessment or (request.scope and _STATED_GOAL.search(request.query))
    ):
        return True
    if _SCOPED_REVIEW.match(request.query) or _REVIEW_CHECK.fullmatch(request.query):
        return True
    return bool(
        _INTAKE_SUBJECT.search(request.query)
        and any(_ASK_FOR_HELP.match(sentence) for sentence in _SENTENCE.split(request.query))
    )


def needs_new_request(text: str) -> bool:
    """Do not use an assessment reply to override a refusal or a different task."""
    return not _can_clarify(_interpret(text))


def asks_for_assessment(text: str, *, supplied_export: bool = False) -> bool:
    """A file alone says nothing about the outcome the operator wants."""
    request = _interpret(text)
    if not request.assessment or request.blocked or request.scope or request.other_goal:
        return False
    return request.signin or (supplied_export and bool(_COMPLETE_FILE_QUESTION.fullmatch(_normalize(text))))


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


def _scope_context(clause: str) -> bool:
    """Check a compatible scope detail that cannot authorize a read by itself."""
    return bool(
        (
            (_REPLY_SCOPE_CONTEXT.fullmatch(clause) or _INCLUSIVE_DETAIL.fullmatch(clause))
            and not _blocked(clause, assessment=False)
        )
        or _TIME_SELECTION.fullmatch(clause)
        or _ACCOUNT_SELECTION.fullmatch(clause)
        or re.fullmatch(_ALL_KINDS, clause)
        or (_REPLY_INCLUSION.fullmatch(clause) and not _LIMITED_SCOPE.search(_NO_FILTER.sub("", clause)))
        or _REPLY_RELATION.fullmatch(clause)
        or _RELEASE_SELECTOR.fullmatch(clause)
        or _COMPLETE_REPLY_CONTEXT.fullmatch(clause)
        or _NOT_DISCUSSED.fullmatch(clause)
    )


def _resolves_scope(original: _Request, reply: str) -> bool:
    """Parse a full-input directive and only compatible additional details."""
    if original.other_goal or not (original.signin or _ACCOUNT.search(original.query)):
        return False
    # An affirmative focused review can accept the unusual-activity review
    # proposed in the scope question. The objective question never implies it.
    scoped_review = not _UNSET_OBJECTIVE.search(original.query) and (
        _SCOPED_REVIEW.match(original.query) or _REVIEW_CHECK.fullmatch(original.query)
    )
    inherited_goal = original.signin and (original.assessment or bool(original.scope and scoped_review))
    # Apply the same whole-file context rules on both turns. A real
    # prerequisite elsewhere in the original question must survive.
    conditions = _REVIEW_CONTEXT.sub("", original.query)
    conditions = _MISSING_SCOPE.sub("", _SCOPE_UNCERTAINTY.sub("", _ASSESSMENT_IF.sub("", conditions)))
    # A condition on a proposed subset can be resolved with a fresh, explicit
    # assessment request. A condition on permission survives a scope answer.
    subset_condition = re.compile(r"\bif you just look at (?:the |a )?(?:right )?(?:part|slice|subset) of\b")
    if original.scope:
        conditions = _SCOPE_ALTERNATIVE.sub("", conditions)
        # A choice of records can be settled by a new explicit full-file
        # request. Other prerequisites and an explicit wait still stand.
        conditions, pending = re.subn(
            r"\b(?:once (?:i|we)(?:'ve| have)? (?:set|chosen|picked) the scope|"
            r"after (?:i|we) tell you whether the (?:beginning|end) of the (?:week|month) is in bounds)(?=[.?!]|$)",
            "",
            conditions,
        )
        if pending:
            inherited_goal = False
        # Only the optional filter is conditional. Never remove "if needed"
        # when it qualifies the review itself or a permission to proceed.
        conditions = re.sub(
            r"\b(?:we|i) could (?:limit|narrow) (?:it|the review) to the "
            rf"{_TIME_SLICE} if needed(?=[,.!]|$)",
            "",
            conditions,
        )
    # A past reference to supplying this file is not a condition on
    # reading it. Preserve a future "when I send it" and any other clause.
    conditions = re.sub(
        r"\bwhen (?:i|we) (?:sent|shared|attached|provided) (?:it|the (?:file|export))\b", "", conditions
    )
    if _CONDITIONAL_REVIEW.search(subset_condition.sub("", _COURTESY.sub("", conditions))):
        return False
    if subset_condition.search(conditions):
        inherited_goal = False

    choice = _normalize(reply)
    if _QUOTE_MARK.search(choice):
        return False
    if _WHOLE_COMPARISON.fullmatch(choice):
        return True
    # Bind an alternate name to the source as described on the first turn.
    # A new "copy" or "download" in the reply can be a different input.
    source_names = set(re.findall(r"\b(?:this|the|my|our|sign[ -]?in|log[ -]?in) (copy|download)\b", original.query))
    if len(source_names) == 1:
        source = source_names.pop()
        choice = re.sub(rf"\b({_COMPLETE}) {source}\b", r"\1 file", choice)
    choice = _SCOPE_INCLUSION.sub("", choice.removesuffix(".").removesuffix("!"))
    # Keep modifiers with their objects. A clause lifting a filter must also
    # name the entire supplied input in a separate affirmative directive.
    choice = re.sub(r", (?=in (?:full|its entirety)\b)", " ", choice)
    choice = re.sub(r"\bfor the scope, ", "", choice)
    choice = re.sub(r"^yes,? ", "", choice)
    # Coordinate affirmative directives without treating their conjunction
    # as a blanket authorization. Each clause must still pass in full.
    choice = re.sub(rf" and (?={_SCOPE_ACTION} {_REPLY_WHOLE}\b)", ". ", choice)
    scope = original.scope
    if scope:
        choice = _SCOPE_NAMED_CHOICE.sub(
            lambda match: "review " + match[0].removeprefix("please ").removesuffix(", please"), choice
        )
    # Split a positively quantified cohort from the whole-file directive.
    choice = re.sub(
        rf"^(include all (?:the )?{_SCOPE_COHORT}) and (?={_WHOLE}\b)",
        r"\1. include ",
        choice,
    )
    if inherited_goal and scope:
        selection, *details = _COORDINATED_GOAL.split(choice, maxsplit=1)
        answers = (scope.dimension_answer, scope.partition_answer)
        if any(answer and answer.fullmatch(selection) for answer in answers) and (
            not details or _REPLY_GOAL.fullmatch(details[0])
        ):
            return True

    assessed = False
    selected = False
    parts = re.split(r"([,.!?;]+)", choice)
    for part, punctuation in zip(parts[::2], [*parts[1::2], ""], strict=True):
        clause = re.sub(r"(?:^please | please$)", "", part.strip()).strip()
        clause = re.sub(r"^and ", "", clause)
        if not clause or clause == "please":
            continue
        if _REPLY_GOAL.fullmatch(clause) and not _SCOPE_DIRECTIVE.match(clause):
            assessed = True
            continue
        if "?" in punctuation:
            return False
        if not selected and _DECISION_LEAD.fullmatch(clause):
            continue
        widening = _WIDEN_SCOPE.fullmatch(clause)
        if _scope_context(clause) or (
            widening and not _blocked(widening["limit"] or widening["filter"], assessment=False)
        ):
            continue
        directive = _SCOPE_DIRECTIVE.match(clause)
        if directive is None or _blocked(directive[0], assessment=True):
            return False
        tail = clause[directive.end() :].strip()
        if _TWO_SOURCES.search(original.query):
            tail = re.sub(r"^from both (?:systems|sources)\b", "", tail)
        tail = tail.removeprefix("and ").strip()
        details = [tail] if _REPLY_GOAL.fullmatch(tail) else _REPLY_DETAIL.split(tail)
        for detail in details:
            if not detail:
                continue
            if _REPLY_GOAL.fullmatch(detail):
                assessed = True
                continue
            if not _scope_context(detail):
                return False
        assessed |= bool(_ASSESS.search(directive[0]))
        selected = True
    return selected and (inherited_goal or (assessed and bool(_SIGNIN.search(choice))))


def accepts_reply(question: str, reply: str | None) -> bool:
    """A reply may clarify intent. Broadening a review requires explicit scope."""
    original = _interpret(question)
    if reply is None or not _can_clarify(original):
        return False
    # A comparison in a clarification must supply two distinct outcomes.
    # Check before interpreting a reply as a fresh direct assessment.
    if _REPEATED_FINDING.search(_normalize(reply)):
        return False
    if original.scope is None and asks_for_assessment(reply):
        return True
    return _resolves_scope(original, reply)


def needs_signin_guidance(text: str) -> bool:
    """Leave supported Detection Quality requests with their existing coordinator."""
    if matches_bundled_review(text) or needs_suite_choice(text):
        return False
    query = _normalize(text)
    return bool(_SIGNIN.search(query) or _ACCOUNT.search(query))


# A still-undecided answer can receive next steps, never permission to read.
# Match the whole reply so a withdrawal or prerequisite is never discarded.
_UNDECIDED_REPLY = re.compile(
    r"(?:i'm|i am|we're|we are) still deciding[.!]?"
    r"(?: (?:just |only )?the (?:most useful|important|relevant) (?:bit|part|records)(?: for now)?(?:, please)?[.!]?)?"
)


def request_signin_input(args: Namespace) -> int:
    """Offer one question, then give instructions without echoing private text or paths."""
    original = _interpret(args.query)
    reply = _normalize(args.reply or "")
    unsettled = original.scope and _UNDECIDED_REPLY.fullmatch(reply)
    if not _can_clarify(original) or (args.reply is not None and not unsettled and _interpret(args.reply).blocked):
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
        else "What should I check in the supplied sign-ins, such as whether the activity looks unusual?"
    )
    if not clear and args.entra_export is None and _SIGNIN.search(_normalize(args.query)):
        question = "Which redacted local sign-in export and concern should I use for the review?"
    guidance = "Repeat the original request."
    detail = original.scope or _interpret(args.reply or "").scope
    confirm_scope = not (clear or _UNSET_OBJECTIVE.search(_normalize(args.query))) and detail is not None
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
    if args.reply is None or (confirm_scope and (_MISSING_REFERENCE.search(reply) or _INDIRECT_REPLY.search(reply))):
        result.update(status="clarification_required", question=question, message=question + "\n" + guidance)
    print(json.dumps(result, indent=2) if args.json else result["message"])
    return 2
