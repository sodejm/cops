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
    r"rules?|agreements?|briefings?|packets?)"
)
# Test logs are a distinct subject, even when they occur inside a reference.
_DETAIL = (
    r"(?:(?:handover|handoff|review|reviewer|change|request|approval|coverage|inventory|"
    r"policy|release|status|renewal|group|owner|ownership|directory|stewardship|namespace|"
    r"consent|sign ?off|scope|build|role|service|evidence|event|test(?! (?:event )?logs?\b)) ){0,2}"
)
_PREFIX = (
    r"(?:(?:our|my|the|this|these|that|those|each|a) )?(?:(?:one|two|both) )?"
    r"(?:(?:attached|enclosed|supplied|provided|signed|approved|local|sample|example|fictional|"
    r"mock|pretend|training) ){0,2}"
)
_REFERENCE = rf"{_PREFIX}{_DETAIL}{_DOCUMENT}"
_SOURCE = rf"(?:in|on|from) {_REFERENCE}"
_RECORD = rf"{_DETAIL}{_DOCUMENT}(?: {_SOURCE})?"
_TOPICS = {
    "ad-specialist": rf"active directory (?:{_RECORD}|(?:groups?|teams?) {_SOURCE})",
    "api-security-specialist": rf"(?:open)?api {_RECORD}",
    "appsec-engineer": rf"(?:app|application) (?:patch {_RECORD}|patches {_SOURCE})",
    "cloud-posture-specialist": rf"cloud (?:policy|services?) {_RECORD}",
    "forensic-collector": rf"test (?:event )?(?:logs?|(?:log|marker) {_RECORD})",
    "host-specialist": rf"(?:linux|windows) baseline {_RECORD}",
    "kubernetes-specialist": rf"(?:kubernetes|k8s) (?:{_RECORD}|namespaces? {_SOURCE})",
    "network-segmentation-specialist": rf"(?:(?:network (?:policy|zone)|traffic policy) {_RECORD}|network zones {_SOURCE})",
    "secrets-remediation-specialist": rf"(?:redacted|masked) remediation {_RECORD}",
    "supply-chain-specialist": rf"(?:build provenance|artifact provenance|build artifact) {_RECORD}",
    "threat-intel-analyst": rf"threat (?:briefings?|(?:claim|attribution|intelligence) {_RECORD}|claims? {_SOURCE})",
    "tls-crypto-specialist": rf"(?:tls (?:certificates? {_SOURCE}|(?:certificate )?{_RECORD})|certificate expiration {_RECORD})",
}

# Match the whole request. The first record supplies the only subject, so a
# comparison cannot silently discard an alternative or an unrelated task.
_SUBJECT = rf"{_PREFIX}(?P<record>[a-z0-9 ]+?)"
_FIELD_NAME = (
    r"(?:(?:missing|different|pending|outstanding) )?"
    r"(?:(?:primary(?: and backup)?|backup|review|approval|renewal|expiration|"
    r"expiry|release|action|named|assigned|cited|listed|incoming|second|coverage) )?"
    r"(?:owners?|reviewers?|approvers?|custodians?|dates?|"
    r"signatures?|sign ?offs?|approvals?|timestamps?|references?|sources?|citations?|teams?|deadlines?|gaps?)"
)
_FIELD = rf"(?:(?:an?|the) )?{_FIELD_NAME}"
_REPORT = (
    r"(?:(?:an?|the) )?(?:(?:ownership|approval|coverage|renewal|review|status) "
    r"(?:report|register|summary|table|list)"
    rf"|(?:list|summary|table|index|timeline) of {_FIELD}|timeline)"
)
_CREATE = rf"(?:make|create|draft|prepare|(?:i|we)(?: need|'d like| would like)|give me) {_REPORT}"
_LIST = rf"(?:report|list|show|summari[sz]e|identify|flag|lay out|make a list of) {_FIELD}(?: and {_FIELD})?"
_STATUS = rf"(?:still )?(?:lacks?|needs?|(?:have|has)(?: no)?|(?:are|is) missing|omits?|omitted) {_FIELD}(?: on file)?"
_WHICH = r"(?:(?:check|show|list|report|identify|tell me) )?(?:which|what) (?:of )?"
_PROVISION = r"(?:clauses?|statements?|terms?|provisions?|sections?|parts?|requirements?)"
_ENTRIES = rf"(?:rows?|entr(?:y|ies)|items?|records?|teams?|groups?|{_PROVISION})"
_IN_RECORD = rf"(?:(?:(?:the|each|any|all) )?{_ENTRIES} (?:in|from|on|of) )?{_SUBJECT}"
# Only the subject can name a specialist. A neutral standard can identify
# the provision and its source, without introducing another subject.
_STANDARD = rf"{_PREFIX}(?:{_DETAIL}{_DOCUMENT}|(?:agreed )?{_PROVISION})(?: {_SOURCE})?"
_COMPARISON = r"(?:match(?:es)?|agrees? with|contradicts?|covers?|meets?|reflects?)"
# A leading source is only relevant to a request for its fields or rows.
_FROM_SOURCE = rf"(?:{_CREATE}|{_LIST}|{_WHICH}{_ENTRIES} {_STATUS}|(?:group|sort) {_ENTRIES} by {_FIELD})"
_GOALS = (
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
_PERIOD = re.compile(r"(?: by (?:day|week|month|quarter|year)|, (day|week|month|quarter|year) by \1)$")


def paperwork_outcomes(clause: str) -> frozenset[str]:
    """Check a normalized, affirmative request after the shared context guards."""
    body = _PERIOD.sub("", _COURTESY.sub("", clause, count=1))
    return frozenset(
        f"cops-{owner}"
        for goal in _GOALS
        if (match := re.fullmatch(goal, body))
        for owner, topic in _TOPICS.items()
        if re.fullmatch(topic, match["record"])
    )
