"""Recognize administrative questions about a single set of supplied records."""

from __future__ import annotations

import re

# A subject must qualify a record or an entry located in a named record.
# A bare group or certificate can describe something outside the paperwork.
_DOCUMENT = (
    r"(?:records?|registers?|reports?|logs?|worksheets?|checklists?|lists?|entries|rows?|notes?|"
    r"forms?|sheets?|inventor(?:y|ies)|tables?|receipts?|guides?|matri(?:x|ces)|plans?|"
    r"ledgers?|schedules?|calendars?|summar(?:y|ies)|timelines?|trackers?|rosters?|"
    r"handbooks?|binders?|paperwork|minutes|files?|policies|requirements?|rules?|agreements?)"
)
_DETAIL = (
    r"(?:(?:handover|handoff|review|reviewer|change|request|approval|coverage|inventory|"
    r"policy|release|status|renewal|group|ownership|directory|stewardship|namespace|consent|signoff|scope|build) ){0,2}"
)
_PREFIX = (
    r"(?:(?:our|my|the|this|these|that|those|each|a) )?(?:(?:one|two|both) )?"
    r"(?:(?:attached|enclosed|supplied|provided|signed|approved|local|sample|fictional|mock|training) ){0,2}"
)
_REFERENCE = rf"{_PREFIX}{_DETAIL}{_DOCUMENT}"
_SOURCE = rf"(?:in|on|from) {_REFERENCE}"
_RECORD = rf"{_DETAIL}{_DOCUMENT}(?: {_SOURCE})?"
_TOPICS = {
    "ad-specialist": rf"active directory (?:{_RECORD}|(?:groups?|teams?) {_SOURCE})",
    "api-security-specialist": rf"(?:open)?api {_RECORD}",
    "appsec-engineer": rf"(?:app|application) patch {_RECORD}",
    "cloud-posture-specialist": rf"cloud (?:policy|services?) {_RECORD}",
    "forensic-collector": rf"test (?:event )?(?:logs?|(?:log|marker) {_RECORD})",
    "host-specialist": rf"(?:linux|windows) baseline {_RECORD}",
    "kubernetes-specialist": rf"(?:kubernetes|k8s) (?:{_RECORD}|namespaces? {_SOURCE})",
    "network-segmentation-specialist": rf"(?:network (?:policy|zone)|traffic policy) {_RECORD}",
    "secrets-remediation-specialist": rf"(?:redacted|masked) remediation {_RECORD}",
    "supply-chain-specialist": rf"(?:build provenance|artifact provenance|build artifact) {_RECORD}",
    "threat-intel-analyst": rf"threat (?:briefings?|(?:claim|attribution) {_RECORD})",
    "tls-crypto-specialist": rf"(?:tls (?:certificates? {_SOURCE}|(?:certificate )?{_RECORD})|certificate expiration {_RECORD})",
}

# Match the whole request. The first record supplies the only subject, so a
# comparison cannot silently discard an alternative or an unrelated task.
_SUBJECT = rf"{_PREFIX}(?P<record>[a-z ]+?)"
_FIELD = (
    r"(?:(?:an?|the|missing|different|pending) )?(?:(?:primary(?: and backup)?|backup|"
    r"review|approval|renewal|expiration|"
    r"expiry|action|named|assigned|cited) )?(?:owners?|reviewers?|approvers?|custodians?|dates?|"
    r"signatures?|sign ?offs?|approvals?|timestamps?|references?|sources?|teams?|deadlines?|gaps?)"
)
_REPORT = (
    r"(?:(?:an?|the) )?(?:(?:ownership|approval|coverage|renewal|status) (?:report|register|summary|table|list)"
    rf"|(?:list|summary|table|index) of {_FIELD})"
)
_GOALS = (
    rf"(?:compare|check|match) {_SUBJECT} (?:with|against|to|and) {_REFERENCE}",
    rf"(?:does|do) {_SUBJECT} (?:match|agree with|contradict) {_REFERENCE}",
    rf"(?:report|list|show|summari[sz]e|identify|flag|lay out|make a list of) {_FIELD} (?:from|in|on|for|of) {_SUBJECT}",
    rf"(?:check|review) {_SUBJECT} for (?:missing|inconsistent|outstanding|overdue) {_FIELD}",
    rf"(?:which|what) {_FIELD} (?:are|is) (?:missing|outstanding|overdue) (?:from|in|on) {_SUBJECT}",
    rf"(?:which|what) (?:of )?{_SUBJECT} (?:still )?(?:lack|need|have|have no|are missing|omit|omitted) {_FIELD}",
    rf"who is (?:listed|recorded|named) as {_FIELD} (?:of|for|on) {_SUBJECT}",
    rf"(?:group|sort) {_SUBJECT} by {_FIELD}",
    rf"(?:turn|convert) {_SUBJECT} into {_REPORT}",
    rf"(?:make|create|draft|prepare|i need|we need|give me) {_REPORT} (?:from|for|of|in) {_SUBJECT}",
)
_COURTESY = re.compile(r"(?:(?:can|could|would|will) you )?(?:(?:please|kindly) )?(?:tell me )?")
_PERIOD = re.compile(r"(?: by (?:day|week|month|quarter|year)|, (day|week|month|quarter|year) by \1)$")


def paperwork_outcomes(clause: str) -> frozenset[str]:
    """Check a normalized, affirmative request after the shared context guards."""
    body = _PERIOD.sub("", _COURTESY.sub("", clause, count=1))
    for goal in _GOALS:
        if match := re.fullmatch(goal, body):
            return frozenset(
                f"cops-{owner}" for owner, topic in _TOPICS.items() if re.fullmatch(topic, match["record"])
            )
    return frozenset()
