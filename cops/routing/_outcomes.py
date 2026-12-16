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
    r"(?:can|will|could|would) you|(?:i|we)(?: (?:want|need|would like)|'d like)|"
    r"how (?:much|often|can|do|should|would|to)|which|what|who|(?:where|when) (?:can|do|should|would)|"
    r"(?:can|are|is|does|do|would|should|did) (?:it|they|we|i|the|this|these|those|our|any|anything|anyone|"
    r"that|there|one|an?)|"
    r"work out|score|judge|lay out|point out|translate|give|fit|match|compute|calculate|tally|mark|make|put|look (?:at|for|over|through)|show|review|check|compare|help|assess|evaluate|explain|tell|flag|include|rank|sort|"
    r"reconstruct|walk (?:me|us) through|measure|trace|summari[sz]e|use|turn|convert|adapt|"
    r"propose|sketch|create|revise|modify|pull out|put together|read|"
    r"design|plan|outline|map|write|build|suggest|draft|prepare|recommend|list|identify"
    r")\b"
)
_CONTEXT_ONLY = _terms(
    r"(?:the|higher|top) priority|decid(?:e|ing) between|(?<!marked )(?<!labelled )(?<!labeled )either|torn between|"
    r"(?:(?:one|only|single) (?:submission|brief|deliverable|sign off)|(?:we|they) disagree on)|"
    r"no (?:decision|draft|review|analysis) (?:yet|to)|(?:paused|hold) (?:the |our )?(?:review|planning|query)|"
    r"should (?:we|i) (?:send|share|bring)|(?:application|entry|registration) form|"
    r"changed my mind|on hold|no longer want|leave .{0,64}\b(?:alone|unreviewed)|"
    r"(?:weather|storm|calendar|traffic|sports) alerts?|(?:smoke|metal|carbon monoxide) detectors?|"
    r"what is (?:an?|the) (?:sentinel|kusto|kql) (?:query|search)[?.!]*$|"
    r"(?:or|and) (?:a |an |the |instead )?(?:review|check|draft|write|compare|plan) (?!receipts|ins)|or assess|"
    r"what if|if we|suppose|hypothetically|not sure|not yet|not asking|never|no need|"
    r"don't(?! (?:belong|lead to)\b)|do not|haven't|have not|without (?!including\b|seeing\b|assuming\b|offsets?\b|losing\b)|doesn't (?:say|show)|"
    r"can't tell|aren't listed|hold off|never mind|cancel|(?:request|review|task) (?:was |is )?cancell?ed|"
    r"no request|(?:only|just) (?:sharing|discussing|quoting|an example|background|want to explain)|"
    r"anything unusual|(?:where|what|which) (?:to|should we) start|"
    r"proofread|(?:copy|translate|rewrite|explain) (?:this|the) (?:sentence|title|text)|"
    r"for spelling|check (?:the )?spelling|(?:for|as) (?:a |an )?(?:background|example) only|"
    r"(?<!assuming )what .{0,90} means|(?:but )?leave (?:that|it|this) to|put something together|"
    r"what (?:does|the term) .{0,90}\bmeans?|definition of|meaning of|define (?:the )?(?:word|term|phrase|expression)"
)
_QUOTE = re.compile(r"""["“”‘\x60]|(?<!\w)['’]""")

# The left expression names a subject. The right expression identifies a
# decision or an output, not a general action such as review or check.
_PAIRS = (
    # With a generic subject, require a narrower decision to avoid giving all
    # of the broader goals below the same weight on an unrelated request.
    (
        "detection-engineer",
        _terms(r"warnings?|notices?|alerts?|flags?|predictions?"),
        _terms(r"precision and recall|recall and precision|false alarm (?:count|rate|percentage|frequency|ratio)"),
    ),
    (
        "identity-specialist",
        _terms(r"roles|sharing report|account list|group memberships?"),
        _terms(r"(?:submit|create|request) and approve|more than read access|kept (?:\w+ ){0,3}role beyond"),
    ),
    (
        "incident-responder",
        _terms(r"exercise|drill|simulation"),
        _terms(r"coordinat(?:e|ing) (?:the )?response|recovery plan|response timeline"),
    ),
    (
        "logging-architect",
        _terms(r"app|application|tool|kiosk|system|services?"),
        _terms(
            r"what to record|should record|timestamp(?: and \w+)? conventions?|"
            r"what should go into the history of"
        ),
    ),
    (
        "soc-analyst",
        _terms(r"sign ins?|logins?|alerts?"),
        # Distinguish one alert's disposition from estimating a rate over a set.
        re.compile(r"^(?!.*\bhow often\b).*\bfalse alarm\b(?! (?:count|rate|percentage|frequency|ratio)\b)"),
    ),
    (
        "soc-analyst",
        _terms(r"sign ins?|logins?|alerts?|failed attempts|failures? (?:followed by|then)"),
        _terms(
            r"reconstruct|what happened|same (?:activity|event|sequence)|back (?:that|it|this) up|"
            r"supports? or contradicts?|(?:usual|new) (?:device|location)|(?:failed|"
            r"successful) (?:sign ins?|logins?) .{0,55}(?:successful|failed|stop)|(?:timeline|"
            r"timestamps?) .{0,60}(?:show|say|match|support)|suspicious|unusual|concerning|concern|triage|"
            r"closer look|one case|related(?! (?:test )?cases)|connected|same case|"
            r"urgen(?:tly|cy)|prioriti[sz]e for (?:review|investigation)|"
            r"worth investigating|severity|stand out|corroborate[sd]?|weigh (?:\w+ ){0,4}evidence|"
            r"(?:need|needs|merits?|deserves?) (?:\w+ ){0,3}(?:attention|explanation|look|investigation|review)|"
            r"leave open|least like|out of place|case (?:summary|brief)|(?:weigh|compare) (?:\w+ ){0,3}explanations|"
            r"sequence of (?:\w+ ){0,5}(?:logins?|sign ins?)|(?:usual|normal) (?:\w+ ){0,2}pattern|"
            r"(?:consistent|inconsistent) with|first appearances?|what set off|(?:look at|investigate|review) first|"
            r"(?:assessment|second opinion) (?:of|on) (?:\w+ ){0,3}alert|(?:close|explain) it|"
            r"follow up on|(?:close|dismiss|escalate) (?:the |these |this )?(?:alerts?|cases?)"
        ),
    ),
    (
        "incident-responder",
        _terms(
            r"response (?:timeline|sequence|procedures?|checklist|handover)|communication and escalation|(?:laptop|"
            r"phone) loss|incidents?|breach|data (?:loss|exposure)|response (?:plan|checklist|drill|"
            r"handoffs)|outage|tabletop|incident drill|(?:service |mock )?(?:disruption|interruption)|"
            r"(?:exercise|simulation|drill) (?:plan|closeout|handoffs?)|"
            r"(?:paper|coordination|response) exercise"
        ),
        _terms(
            r"(?:sketch|propose|design|draft|outline|adapt|recommend) (?:\w+ ){0,6}response (?:plan|"
            r"checklist)|response (?:sequence|procedures?)|first day|hand (?:off|over)|handover|"
            r"after action|recovery checklist|keeping evidence|preserve evidence|escalat(?:e|ion)|notify|"
            r"notification (?:plan|timeline|deadlines?|requirements?|steps)|first (?:steps|shift|hour)|"
            r"communications?|responsibilities|"
            r"response decisions?|decision points|containment|exercise timeline|rehears(?:e|al)|roles and decisions|"
            r"coordinat(?:e|ing) (?:the )?response|response timeline|lessons learned|"
            r"update schedule|handing (?:back|over)|handing .{0,65} (?:from|to)|playbook|"
            r"response handoffs?|recovery decisions?|(?:open|declare|close) (?:an?|the) incident|"
            r"(?:who|team) (?:\w+ ){0,3}(?:decides?|declares?|writes?|approves?|signs? off|leads?|makes?|owns?)|"
            r"(?:decision|meeting|response|exercise) (?:leads?|owners?|log|agenda)|ownership|"
            r"roles and approvals|agenda|handback|retrospective|status updates?|closeout|recovery plan"
        ),
    ),
    (
        "sentinel-kql-engineer",
        _terms(r"sentinel|kql|kusto"),
        _terms(
            r"(?:need|want|like|revise|update|rewrite|modify|adapt|convert|sketch|turn|"
            r"translate|write) (?:\w+ ){0,5}(?:query|search)|(?:write|draft|create|build|fix|format|express|compose|"
            r"adjust|debug) (?:\w+ ){0,4}"
            r"(?:query|kql|kusto|count|sentinel search)|into (?:a )?(?:kql|kusto|sentinel query)|"
            r"query (?:to|that|for|using)|(?:give|show|need|want) (?:\w+ ){0,5}(?:kql|kusto|sentinel query)|"
            r"(?:how (?:do|can) (?:i|we)|help (?:me|us)) (?:count|group|total|sum|average|aggregate) "
            r".{0,110}\b(?:kusto|kql|sentinel)"
        ),
    ),
    (
        "identity-specialist",
        _terms(
            r"assigned roles|nested groups?|access levels?|(?:read|write) access|"
            r"effective access|role export|delegated consent|role (?:assignments?|matrix)|permissions?|"
            r"(?:access|permission) (?:sheet|review|matrix|list)|(?:group|role) memberships?|grants?|entitlements?|(?:delegated|access) rights|(?:access|approval) workflow"
        ),
        _terms(
            r"(?:trace|retain|keep|actual|actually|ended up with) (?:[\w']+ ){0,8}access|(?:which|"
            r"who) .{0,60}(?:permit|manage|let|allow|can)|(?:entitlements?|grants?) that allow|"
            r"beyond (?:the )?(?:listed |assigned )?duties|through group inheritance|inherit|entitled|gain|"
            r"too (?:much|broad)|no longer need|least privilege|unnecessary|excessive|"
            r"still have access|administrative scope|read only|effective (?:access|permissions?)|allowed to|"
            r"broader than|beyond (?:\w+ ){0,3}required|standing privileges|"
            r"(?:let|allow) (?:someone|users?|people) (?:to )?(?:read|see|change|edit)|"
            r"(?:remain|still available) after|also approve|"
            r"(?:request|submit|create) and approve|(?:business|current|valid) (?:reason|justification)|sponsor|"
            r"job (?:role|duties|description)|(?:scope|source) of (?:the |each )?(?:grants?|permissions?)|"
            r"(?:grant|access|permission) (?:\w+ ){0,3}(?:comes?|comes from|derived|needed|justified)|"
            r"who (?:could|can) (?:change|edit|approve|update|modify|access)|"
            r"(?:review|check) (?:\w+ ){0,4}(?:permissions|grants|entitlements|role assignments)(?!\.\w)|"
            r"justify|justification|inherits?|job descriptions|still has permissions?|"
            r"(?:just )?enough permissions?|(?:can|could) (?:actually )?(?:change|modify|edit)|"
            r"more than read access|(?:can|may) .{0,55}edit .{0,65}only .{0,24}view"
        ),
    ),
    (
        "logging-architect",
        _terms(
            r"(?:app|application|service) (?:should )?log|authentication records|event (?:payloads?|time)|"
            r"timestamps? .{0,60}events?|retention (?:requirement|policy)|history of configuration changes|"
            r"logging|logs|log (?:records?|data|entries|events?|fields?|files?|pipeline)|(?:audit|"
            r"application|practice) events?|audit (?:logs?|messages?)|"
            r"events? (?:\w+ ){0,6}(?:retain|keep) for (?:\w+ ){0,3}review|"
            r"(?:app|application|service) (?:\w+ ){0,6}events?|events? and fields|audit trail|"
            r"event (?:identifiers?|names?|fields?|records?|schemas?|types?)|events? should .{0,64}\blog"
        ),
        _terms(
            r"logging format|timestamp fields|(?:original|recorded) event time|(?:app|"
            r"service) (?:should )?log|(?:keep|pick|send|store) (?:\w+ ){0,5}logs|(?:where|what|"
            r"how) to record|(?:record|store) (?:the )?outcome|searchable|archive|(?:which|"
            r"what) (?:\w+ ){0,3}(?:fields|events)|recorded|capture|collect(?:ing|ion)?|"
            r"timestamp conventions?|instrument|emit|"
            r"(?:link|correlate) (?:\w+ ){0,4}log (?:records|entries)|common format|log fields|"
            r"(?:write|add) to (?:\w+ ){0,3}audit log|"
            r"log (?:format|schema)|logging (?:layout|design|plan|spec(?:ification)?)|retention(?! control)|"
            r"event (?:identifiers?|fields?|names?)|required fields|(?:should|to) (?:we )?record|"
            r"(?:design|propose|draft|specify|define) (?:\w+ ){0,5}(?:events?|logging|audit trail)|"
            r"(?:logs|events) (?:\w+ ){0,5}flow|missing sources"
        ),
    ),
    (
        "detection-engineer",
        _terms(
            r"detectors?|warning rules?|practice alerts?|(?:labell?ed|marked) (?:normal|expected)|"
            r"alert logic|thresholds? .{0,55}(?:labell?ed|rule)|rules? and event replays|"
            r"version of (?:\w+ ){0,4}rule|rule checks|trigger the rule|(?:alert|detection|monitoring|suppression) rules?|detections?|"
            r"suppression logic|rule (?:thresholds?|version|change|against)|"
            r"(?:labell?ed|scored) (?:\w+ ){0,3}(?:alerts?|examples?|cases?|samples?|sets?)|"
            r"(?:reviewed|gold|expected|actual) labels?|alert(?:ing)? (?:quality|accuracy)|"
            r"expected and actual (?:alerts?|warnings?)|should alert|rules? versions?|"
            r"rules? (?:and|with) labell?ed|confusion matrix|(?:example|sample|test|pretend) rule|"
            r"rule (?:\w+ ){0,4}alert"
        ),
        _terms(
            r"(?:how often|how well|as intended|gaps?|miss|overfire|fires?|too noisy|too many alerts|"
            r"trigger the rule|more than once)|coverage|(?:false|true) (?:positives?|negatives?)|precision|"
            r"recall|what (?:fraction|percentage)|false alarm (?:count|rate|percentage|frequency|ratio)|"
            r"catches|catch more|missed (?:more|fewer)|misses|false alarms|missed alerts?|confusion matrix|"
            r"(?:quality|accuracy) (?:measures?|metrics?)|(?:better|worse) overall|"
            r"compare (?:the |those |these )?(?:\w+ ){0,4}(?:checks|results|marks|predictions)|"
            r"(?:positive|negative|test|regression) cases|labell?ed (?:cases|scenarios)|needs testing|"
            r"cases (?:\w+ ){0,4}cover|missed (?:cases|events|conditions)|"
            r"(?:hide|mask)s? (?:\w+ ){0,4}(?:alerts?|cases?)"
        ),
    ),
    (
        "compliance-auditor",
        _terms(
            r"audit (?:file|folder)|policy requires|(?:need|needs) (?:evidence|proof)|"
            r"attestations?|audit (?:period|checklist)|(?:training|approval|separation|"
            r"frequency) requirement|policy .{0,48}exception|controls?|audit (?:sample|evidence|review|"
            r"requirement|packet|materials)|compliance|"
            r"auditors?|(?:sample|supplied|example) (?:documents?|exhibits?|artifacts?)|"
            r"(?:evidence|approval) (?:packet|requirement)|obligations?|attestations?|"
            r"(?:requires?|need) proof|(?:support|substantiate|backs? up) (?:\w+ ){0,2}claim|"
            r"(?:records?|documents?|evidence) (?:actually )?demonstrate|"
            r"requirement (?:for|to)|policy requirement|(?:in|for) the audit|exception memos?"
        ),
        _terms(
            r"(?:meets?|back up) (?:\w+ ){0,5}requirements?|document(?:ary support|ed evidence)|(?:dates?|"
            r"period) .{0,80}(?:approvals?|audit)|(?:missing|weakest|strongest) .{0,64}(?:control|evidence)|"
            r"prove|establish|signed off|backs? up (?:the |our )?claim|missing proof|"
            r"contradictions|lack evidence|satisfy|sufficien(?:t|cy)|enough|meets? (?:the|our|"
            r"a) requirement|trace|review period|"
            r"evidence gaps?|missing evidence|supports? (?:the|our|a) (?:claim|conclusion|control)|"
            r"unsupported|substantiate|supporting records|gap assessment|need proof|approvals? show|"
            r"(?:has|have) gaps|demonstrate|(?:identify|flag|find|list|note) (?:\w+ ){0,3}gaps?|"
            r"(?:support|supports|back up) (?:\w+ ){0,4}(?:requirement|claim|assertion|conclusion)|"
            r"(?:packet|documents?|records?|evidence) (?:\w+ ){0,3}(?:confirm|show|prove)|"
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
    # Keep filename extensions attached. Dropping ".csv" before testing the
    # subject can make a bare upload look like an instruction to review access.
    clauses = re.split(r"[!?;]+|\.(?!\w)", normalized)
    requests = [clause for clause in clauses if _REQUEST.search(clause.strip())]
    return frozenset(
        f"cops-{owner}"
        for owner, topic, goal in _PAIRS
        if topic.search(normalized) and any(goal.search(request) for request in requests)
    )
