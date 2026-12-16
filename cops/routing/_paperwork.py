"""Recognize administrative questions about a single set of supplied records."""

from __future__ import annotations

import re

# A subject must qualify a record or an entry located in a named record.
# A bare group or certificate can describe something outside the paperwork.
_DOCUMENT = (
    r"(?:records?|registers?|reports?|logs?|worksheets?|checklists?|lists?|entries|rows?|notes?|"
    r"forms?|sheets?|inventor(?:y|ies)|tables?|receipts?|guides?|matri(?:x|ces)|plans?|"
    r"ledgers?|schedules?|calendars?|summar(?:y|ies)|timelines?|trackers?|rosters?|"
    r"handbooks?|binders?|paperwork|minutes|files?|polic(?:y|ies)|documentation|requirements?|"
    r"rules?|agreements?|briefings?|packets?|spreadsheets?|workbooks?|slips?|descriptions?)"
)
# Test logs are a distinct subject, even when they occur inside a reference.
_DETAIL = (
    r"(?:(?:handover|handoff|review|reviewer|change|request|approval|coverage|inventory|"
    r"policy|release|status|renewal|group|owner|ownership|directory|stewardship|namespace|software|"
    r"consent|sign ?off|scope|build|role|service|evidence|event|test(?! (?:event )?logs?\b)) ){0,2}"
)
_PREFIX = (
    r"(?:(?:our|my|the|this|these|that|those|each|a) )?(?:(?:one|two|both) )?"
    r"(?:(?:attached|enclosed|supplied|provided|signed|approved|local|sample|example|fictional|"
    r"mock|pretend|training|practice) ){0,2}"
)
_REFERENCE = rf"{_PREFIX}{_DETAIL}{_DOCUMENT}"
_SOURCE = rf"(?:in|on|from) {_REFERENCE}"
_RECORD = rf"{_DETAIL}{_DOCUMENT}(?: {_SOURCE})?"
_TOPICS = {
    "ad-specialist": (
        rf"(?:active directory (?:{_RECORD}|(?:groups?|teams?) {_SOURCE})|"
        rf"{_DOCUMENT} of active directory (?:groups|teams))"
    ),
    "api-security-specialist": rf"(?:open)?api {_RECORD}",
    "appsec-engineer": rf"(?:app|application) (?:patch {_RECORD}|patches {_SOURCE})",
    "cloud-posture-specialist": rf"cloud (?:policy|services?|subscriptions?) (?:{_RECORD}|reviews)",
    "forensic-collector": rf"test (?:event )?(?:logs?|(?:log|marker) {_RECORD})",
    "host-specialist": rf"(?:linux|windows|desktop|workstation|computer|laptop) baseline (?:{_RECORD}|approvals|sign ?offs)",
    "kubernetes-specialist": rf"(?:kubernetes|k8s) (?:{_RECORD}|namespace applications?|namespaces? {_SOURCE})",
    "network-segmentation-specialist": rf"(?:(?:network (?:polic(?:y|ies)|zone|separation|boundary|isolation)|traffic policy) {_RECORD}|network zones {_SOURCE})",
    "secrets-remediation-specialist": rf"(?:redacted|masked) remediation {_RECORD}",
    "supply-chain-specialist": (
        rf"(?:(?:(?:build|artifact|software) provenance|build artifact) (?:{_RECORD}|statements?)|"
        rf"build attestations?(?: {_SOURCE})?)"
    ),
    "threat-intel-analyst": (
        rf"(?:threat (?:(?:claim|attribution|intelligence) {_RECORD}|claims? {_SOURCE})|"
        r"(?:threat|intelligence) (?:briefings?|briefs?|bulletins?|reports?|digests?|assessments?))"
    ),
    "tls-crypto-specialist": (
        rf"(?:tls {_RECORD}|certificate expiration {_RECORD}|"
        rf"(?:tls|ssl|https|web|digital|server) (?:certificates? {_SOURCE}|certificate (?:{_RECORD}|renewals)))"
    ),
}

# Match the whole request. The first record supplies the only subject, so a
# comparison cannot silently discard an alternative or an unrelated task.
_SUBJECT = rf"{_PREFIX}(?P<record>[a-z0-9 ]+?)"
_FIELD_NAME = (
    r"(?:(?:missing|different|pending|outstanding|repeated|duplicate|responsible) )?"
    r"(?:(?:primary(?: and backup)?|backup|review|approval|renewal|expiration|"
    r"expiry|release|action|named|assigned|cited|listed|incoming|new|second|coverage|event|due) )?"
    r"(?:owners?|reviewers?|approvers?|custodians?|managers?|suppliers?|dates?|"
    r"signatures?|sign ?offs?|approvals?|timestamps?|references?|sources?|citations?|footnotes?|teams?|deadlines?|gaps?|decisions?|status)"
)
_FIELD = rf"(?:(?:an?|the) )?{_FIELD_NAME}"
_REPORT = (
    r"(?:(?:an?|the) )?(?:(?:ownership|approval|coverage|renewal|review|status|sign ?off) "
    r"(?:report|register|summary|table|list|diary|checklist|sheet|tracker)"
    rf"|(?:list|summary|table|index|timeline) of {_FIELD}|timeline|chronology|(?:single )?roster)"
)
_CREATE = rf"(?:make|create|draft|prepare|put together|(?:i|we)(?: need|'d like| would like)|give me) {_REPORT}"
_ENUMERATE = r"(?:report|list|show|summari[sz]e|identify|flag|lay out|make a list of|count|tally|point out)"
_LIST = rf"{_ENUMERATE} (?:any )?{_FIELD}(?: and {_FIELD})?"
_STATUS = rf"(?:still )?(?:lacks?|needs?|(?:have|has)(?: no)?|(?:are|is) missing|omits?|omitted) {_FIELD}(?: on file)?"
_WHICH = r"(?:(?:check|show|list|report|identify|tell me) )?(?:which|what) (?:of )?"
_PROVISION = r"(?:clauses?|statements?|terms?|provisions?|sections?|parts?|requirements?)"
_ENTRIES = rf"(?:rows?|entr(?:y|ies)|items?|records?|teams?|groups?|claims?|{_PROVISION})"
_IN_RECORD = rf"(?:(?:(?:the|each|any|all) )?{_ENTRIES} (?:in|from|on|of) )?{_SUBJECT}"
# Only the subject can name a specialist. A neutral standard can identify
# the provision and its source, without introducing another subject.
_STANDARD = rf"{_PREFIX}(?:{_DETAIL}{_DOCUMENT}|(?:agreed )?{_PROVISION})(?: {_SOURCE})?"
_COMPARISON = r"(?:match(?:es)?|agrees? with|contradicts?|covers?|meets?|reflects?)"
# "Rows without dates" and "rows with missing dates" have the same
# filing intent. Keep the field attached to entries in the named record.
_INCOMPLETE = rf"{_ENUMERATE} (?:the )?{_ENTRIES} (?:without|lacking|with (?:no|missing)) {_FIELD}"
# Only a bibliography belonging to this document is a neutral comparison.
_CREDITS = r"(?:(?:each|the) )?(?:citations?|footnotes?|references?|source credits?)"
_BIBLIOGRAPHY = r"its (?:own )?(?:bibliography|reference list|source list|list of sources)"
# A leading source is only relevant to a request for its fields or rows.
_FROM_SOURCE = (
    rf"(?:{_CREATE}|{_LIST}|{_INCOMPLETE}|{_WHICH}{_ENTRIES} {_STATUS}|(?:group|sort) {_ENTRIES} by {_FIELD})"
)
_GROUP = r"(?: by (?:department|office))?"
# These subjects need a source to identify the records being discussed.
# A trailing location must not attach to an already complete document.
_CITED_ENTRIES = (
    r"(?:active directory (?:groups?|teams?)|(?:kubernetes|k8s) namespaces?|"
    r"(?:tls|ssl|https|web|digital|server) certificates?|network zones|threat claims?)"
)
_BASELINE = r"(?:linux|windows|desktop|workstation|computer|laptop) baseline (?:approvals|sign ?offs)"
# Some records put the field or the source before the specialist subject.
# Capture only the subject and require a neutral document everywhere else.
_GOALS = (
    rf"{_WHICH}{_PREFIX}(?P<record>{_CITED_ENTRIES}) {_STATUS} (?P<source>{_SOURCE})",
    rf"(?:count|tally) {_PREFIX}(?P<record>{_BASELINE}) {_SOURCE}{_GROUP}",
    rf"(?:count|tally) {_FIELD} (?:on|in|from) {_SUBJECT}{_GROUP}",
    rf"(?:check|compare|match) {_PREFIX}(?:delivery|shipment) manifest (?:with|against|to) {_PREFIX}(?P<record>build attestations?)",
    rf"compare {_SUBJECT} (?:with|against|to|and) {_STANDARD}",
    rf"(?:check|match|review) {_SUBJECT} (?:with|against) {_STANDARD}",
    rf"(?:check|show|tell me) (?:whether|if) {_IN_RECORD} {_COMPARISON} {_STANDARD}",
    rf"(?:does|do) {_IN_RECORD} {_COMPARISON} {_STANDARD}",
    rf"{_WHICH}{_IN_RECORD} {_COMPARISON} {_STANDARD}",
    rf"{_WHICH}{_PROVISION} (?:does|do) {_IN_RECORD} {_COMPARISON}",
    rf"(?:make|create|prepare) a table matching {_IN_RECORD} (?:to|with) {_STANDARD}",
    rf"(?:pair|match) {_IN_RECORD} (?:to|with) (?:its|their) {_FIELD_NAME}",
    rf"(?:tell me )?who (?:signed(?: off on)?|approved) {_IN_RECORD}",
    rf"(?:{_WHICH}{_FIELD} (?:is|are)|(?:is|are) {_FIELD}) (?:listed|recorded|named) (?:in|on|for) {_IN_RECORD}",
    rf"(?:tell me )?who is (?:the )?(?:listed|recorded|named) {_FIELD_NAME} (?:of|for|on) {_IN_RECORD}",
    rf"(?:does|do) {_IN_RECORD} {_STATUS}",
    rf"{_LIST} (?:from|in|on|for|of) {_IN_RECORD}",
    rf"{_INCOMPLETE} (?:in|on|from) {_SUBJECT}",
    rf"(?:match|compare|check) {_CREDITS} (?:in|on|from) {_SUBJECT} (?:to|with|against) {_BIBLIOGRAPHY}",
    rf"(?:check|review) {_SUBJECT} for (?:missing|inconsistent|outstanding|overdue) {_FIELD}",
    rf"{_WHICH}{_FIELD} (?:are|is) (?:missing|outstanding|overdue) (?:from|in|on) {_SUBJECT}",
    rf"{_WHICH}{_IN_RECORD} {_STATUS}",
    rf"(?:tell me )?who is (?:listed|recorded|named) as {_FIELD} (?:of|for|on) {_SUBJECT}",
    rf"(?:group|sort) {_IN_RECORD} by {_FIELD}",
    rf"(?:turn|convert) {_SUBJECT} into {_REPORT}",
    rf"{_CREATE} (?:from|for|of|in) {_SUBJECT}",
    rf"(?:in|on|from|using|based on) {_SUBJECT}, (?:please )?{_FROM_SOURCE}",
    rf"use {_SUBJECT} to {_FROM_SOURCE}",
)
_COURTESY = re.compile(r"(?:(?:can|could|would|will) you )?(?:(?:please|kindly) )?")
_PERIOD = re.compile(r"(?: by (?:reporting period|day|week|month|quarter|year)|, (day|week|month|quarter|year) by \1)$")
_LAYOUT = re.compile(r", (?:with )?one row per (?:machine|computer|service|record)(?: and one column per month)?$")
_REVIEW = re.compile(r"^for (?:the|our) (?:annual|practice) review, ")


# A rehearsal is the context, never an instruction to start another exercise.
# Require an exercise record and an explicit ordering of events. Do not strip
# arbitrary trailing text, which could name another task or discard evidence.
_SCENARIO = (
    r"(?:(?:tabletop|practice|training) exercise|rehearsal(?: incident)?|"
    r"(?:practice|training|mock|fictional|sample|pretend) (?:incident|case))"
)
_EXERCISE_DOCUMENT = r"(?:logs?|records?|forms?|files?|notes?|sheets?|cards?|slips?|packets?)"
_EXERCISE_LOG = rf"{_PREFIX}{_SCENARIO} {_EXERCISE_DOCUMENT}"
_EVENTS = r"(?:(?:the|our|all) )?(?:event entries|entries|events|timestamps)"
_EXERCISE_INPUT = rf"(?:{_EVENTS} (?:in|from|on) )?{_EXERCISE_LOG}"
_CHRONOLOGY = (
    r"(?:a|one|a single) (?:chronology|timeline|chronological index|"
    r"(?:dated|chronological|ordered) list of events)"
)
_MAKE_ORDER = rf"(?:make|build|create|prepare|assemble|give me) {_CHRONOLOGY}"
_SORT = r"(?:group|sort|order|arrange|put|list)"
_BY_TIME = (
    r"(?:by (?:event (?:date|time)|timestamp|when (?:each event|the events) (?:happened|occurred))|"
    r"in (?:chronological order|time order|the order they (?:happened|occurred))|"
    r"from (?:earliest to latest|first to last|oldest to newest))"
)
_FROM_LOG = rf"(?:from|for|using(?: only)?) {_EXERCISE_LOG}, {_COURTESY.pattern}"
_ORDER_NOTE = (
    r"(?:, (?:keeping (?:equal times|events (?:with the same|that share a) timestamp) together|"
    r"with undated (?:events|entries) (?:first|last)))?"
)
_EVENT_ORDER = re.compile(
    rf"(?:{_MAKE_ORDER} (?:of|from) {_EXERCISE_INPUT}|"
    rf"(?:turn|convert) {_EXERCISE_INPUT} into {_CHRONOLOGY}|"
    rf"{_SORT} {_EXERCISE_INPUT} {_BY_TIME}|"
    rf"{_FROM_LOG}(?:{_MAKE_ORDER}|{_SORT} {_EVENTS} {_BY_TIME})|"
    rf"{_MAKE_ORDER} (?:of|for) {_PREFIX}{_SCENARIO} from {_PREFIX}{_EXERCISE_DOCUMENT}|"
    rf"(?:from|using(?: only)?) {_PREFIX}{_EXERCISE_DOCUMENT}, {_COURTESY.pattern}"
    rf"{_MAKE_ORDER} (?:of|for) {_PREFIX}{_SCENARIO}){_ORDER_NOTE}"
)


def orders_exercise_records(clause: str) -> bool:
    """Distinguish chronological filing from deciding how to run a response exercise."""
    return _EVENT_ORDER.fullmatch(_COURTESY.sub("", clause, count=1)) is not None


def paperwork_outcomes(clause: str) -> frozenset[str]:
    """Check a normalized, affirmative request after the shared context guards."""
    body = _COURTESY.sub("", _REVIEW.sub("", clause), count=1)
    if body.startswith(("turn ", "convert ", "make ", "prepare ", "create ")):
        body = _LAYOUT.sub("", body)
    body = _PERIOD.sub("", body)
    owners = set()
    for goal in _GOALS:
        if not (match := re.fullmatch(goal, body)):
            continue
        record = match["record"]
        if source := match.groupdict().get("source"):
            record = f"{record} {source}"
        owners.update(f"cops-{owner}" for owner, topic in _TOPICS.items() if re.fullmatch(topic, record))
    return frozenset(owners)
