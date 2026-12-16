"""Recognize explicit requests for a small set of offline review outcomes.

Use only public, static expressions. Context can supply the subject, but
the outcome must occur in a request. Never compile or cache user text.
"""

from __future__ import annotations

import re

_MAX_TEXT = 512


def _terms(phrases: str) -> re.Pattern[str]:
    """Match whole words or phrases against space-normalized English."""
    return re.compile(rf"\b(?:{phrases})\b")


# A narrative may report a question ("They asked which …"). Only score a
# request at a sentence boundary or following an introductory clause.
_REQUEST = re.compile(
    r"(?:^|, )(?:(?:please|kindly) )?"
    r"(?:"
    r"(?:can|will|could|would) you|(?:i|we) (?:want|need|would like)|"
    r"how (?:much|can|do|should|would|to)|which|what|who|when (?:do|should)|"
    r"(?:can|are|is|does|do|would|should|did) (?:it|they|we|i|the|this|these|those|our|any|anything|anyone|that|there)|"
    r"look at|show|review|check|compare|help|assess|evaluate|explain|tell|flag|include|rank|sort|"
    r"design|plan|outline|map|write|build|suggest|draft|prepare|recommend|list|identify"
    r")\b"
)
_CONTEXT_ONLY = _terms(
    r"(?:the|higher|top) priority|decide between|"
    r"(?:or|and) (?:a |an |the )?(?:review|check|draft|write|compare|assess|plan)|"
    r"what if|if we|suppose|hypothetically|not sure|not yet|not asking|never|no need|"
    r"don't|do not|haven't|have not|without (?!assuming\b)|hold off|never mind|cancel(?:led|ed)?|"
    r"no request|(?:only|just) (?:sharing|discussing|quoting|an example|background|want to explain)|"
    r"anything unusual|(?:where|what|which) (?:to|should we) start|"
    r"proofread|(?:copy|translate|rewrite|explain) (?:this|the) (?:sentence|title|text)|"
    r"what (?:does|the term) .{0,90}\bmeans?|definition of|meaning of|define (?:the )?(?:word|term|phrase|expression)"
)
_QUOTE = re.compile(r"""["“”‘\x60]|(?<!\w)['’]""")

# The left expression names a subject. The right expression identifies a
# decision or an output, not a general action such as review or check.
_PAIRS = (
    (
        "soc-analyst",
        _terms(r"sign ins?|logins?|alerts?|failed attempts|failures? (?:followed by|then)"),
        _terms(
            r"suspicious|unusual|concerning|concern|triage|closer look|one case|related(?! (?:test )?cases)|connected|same case|"
            r"urgen(?:tly|cy)|prioriti[sz]e for (?:review|investigation)|"
            r"false alarm|worth investigating|severity|stand out|corroborate[sd]?|weigh (?:\w+ ){0,4}evidence"
        ),
    ),
    (
        "incident-responder",
        _terms(
            r"incidents?|breach|data (?:loss|exposure)|response (?:plan|checklist|drill|handoffs)|outage|tabletop|incident drill"
        ),
        _terms(
            r"escalat(?:e|ion)|notify|notification (?:plan|timeline|deadlines?|requirements?|steps)|first (?:steps|shift|hour)|communications?|responsibilities|"
            r"response decisions?|decision points|containment|exercise timeline|rehears(?:e|al)|roles and decisions|"
            r"response handoffs?|recovery decisions?|(?:open|declare|close) (?:an?|the) incident"
        ),
    ),
    (
        "sentinel-kql-engineer",
        _terms(r"sentinel|kql|kusto"),
        _terms(
            r"(?:write|draft|create|build|fix|format|express|compose|adjust|debug) (?:\w+ ){0,4}"
            r"(?:query|kql|kusto|count|sentinel search)|into (?:a )?(?:kql|kusto|sentinel query)|"
            r"query (?:to|that|for|using)"
        ),
    ),
    (
        "identity-specialist",
        _terms(
            r"role (?:assignments?|matrix)|permissions?|group memberships?|grants?|entitlements?|(?:delegated|access) rights|(?:access|approval) workflow"
        ),
        _terms(
            r"inherit|entitled|gain|too (?:much|broad)|no longer need|least privilege|unnecessary|excessive|"
            r"still have access|administrative scope|read only|effective (?:access|permissions?)|allowed to|"
            r"broader than|beyond (?:\w+ ){0,3}required|standing privileges|"
            r"(?:let|allow) (?:someone|users?|people) (?:to )?(?:read|see|change|edit)|"
            r"(?:remain|still available) after|also approve"
        ),
    ),
    (
        "logging-architect",
        _terms(
            r"logging|logs|log (?:records?|data|entries|events?|fields?|files?|pipeline)|(?:audit|application|practice) events?|"
            r"(?:app|application|service) (?:\w+ ){0,6}events?|events? and fields|event identifiers"
        ),
        _terms(
            r"(?:which|what) (?:\w+ ){0,3}(?:fields|events)|recorded|capture|collect(?:ing|ion)?|timestamp conventions?|instrument|emit|"
            r"log (?:format|schema)|logging (?:layout|design|plan)|event identifiers|retention|"
            r"(?:logs|events) (?:\w+ ){0,5}flow|missing sources"
        ),
    ),
    (
        "detection-engineer",
        _terms(
            r"(?:alert|detection|monitoring|suppression) rules?|detections?|suppression logic|rule (?:thresholds?|version|change|against)|"
            r"rules? (?:and|with) labell?ed|confusion matrix|(?:example|sample|test|pretend) rule|"
            r"rule (?:\w+ ){0,4}alert"
        ),
        _terms(
            r"coverage|(?:false|true) (?:positives?|negatives?)|precision|recall|catches|catch more|misses|"
            r"(?:positive|negative|test|regression) cases|labell?ed (?:cases|scenarios)|needs testing|missed (?:cases|events|conditions)|"
            r"(?:hide|mask)s? (?:\w+ ){0,4}(?:alerts?|cases?)"
        ),
    ),
    (
        "compliance-auditor",
        _terms(
            r"controls?|audit (?:sample|evidence|review|requirement|packet|materials)|compliance|"
            r"requirement (?:for|to)|policy requirement|(?:in|for) the audit|exception memos?"
        ),
        _terms(
            r"lack evidence|satisfy|sufficien(?:t|cy)|enough|meets? (?:the|our|a) requirement|trace|review period|"
            r"evidence gaps?|missing evidence|supports? (?:the|our|a) (?:claim|conclusion|control)|"
            r"unsupported|substantiate|supporting records|gap assessment|need proof|approvals? show|"
            r"incomplete|(?:exception|change) (?:had|has) (?:an? )?(?:owner|approval)"
        ),
    ),
)


def requested_outcomes(text: str) -> frozenset[str]:
    """Match short affirmative requests, leaving other text to the base router."""
    if len(text) > _MAX_TEXT or _QUOTE.search(text):
        return frozenset()
    normalized = " ".join(text.lower().replace("-", " ").replace("’", "'").split())
    if _CONTEXT_ONLY.search(normalized):
        return frozenset()
    requests = [clause for clause in re.split(r"[.!?;]+", normalized) if _REQUEST.search(clause.strip())]
    return frozenset(
        f"cops-{owner}"
        for owner, topic, goal in _PAIRS
        if topic.search(normalized) and any(goal.search(request) for request in requests)
    )
