"""Recognize explicit requests for a small set of offline review outcomes.

Use only public, static expressions. Context can supply the subject, but
the outcome must occur in a request. Never compile or cache user text.
"""

from __future__ import annotations

import re

from ._paperwork import orders_exercise_records, paperwork_outcomes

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
    r"how (?:many|much|often|long should|can|did|does|do|should|would|to)|which|what|who|where (?:does|did)|(?:where|when) (?:can|do|should|would)|"
    r"(?:can|are|is|does|do|would|should|did) (?:it|its|they|we|i|the|this|these|those|our|any|anything|anyone|"
    r"that|there|one|an?)|"
    r"need|report|triage|spot|draw up|work out|score|judge|lay out|point out|translate|give|fit|match|compute|calculate|tally|mark|make|put|look (?:at|for|over|through)|show|review|check|compare|help|assess|evaluate|explain|tell|flag|include|rank|sort|"
    r"reconstruct|walk (?:me|us) through|measure|trace|summari[sz]e|use|turn|convert|adapt|"
    r"propose|sketch|create|revise|modify|pull out|put together|read|"
    r"design|plan|outline|map|write|build|suggest|draft|prepare|recommend|list|identify"
    r")\b"
)
_REVIEW_ACTION = r"(?:review|inspect|examine|read|check|use|consult|study)"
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
    # A follow-up question cannot supply permission explicitly withheld for this review.
    rf"(?:no|lacks?|denied|refused|withdrew|revoked|wait(?:ing)? for) permission to {_REVIEW_ACTION}|"
    rf"permission to {_REVIEW_ACTION} (?:\w+ ){{1,5}}(?:denied|refused|revoked|withdrawn)|"
    rf"(?:we|i) (?:cannot|can't) {_REVIEW_ACTION} (?:this|the|that|these|those) "
    r"(?:lists?|files?|rosters?|registers?|records?|documents?)|"
    r"(?:if|once|until|unless|after|before) (?:\w+ ){0,3}permission (?:comes?|arrives?|is (?:granted|given))|"
    r"no request|(?:only|just) (?:sharing|discussing|quoting|an example|background|want to explain)|"
    r"anything unusual|(?:where|what|which) (?:to|should we) start|"
    # Document editing and locating an existing file do not ask for a review.
    r"alphabeti[sz]e|spelling|formatting|editable format|typos?|palette|translation|"
    r"(?:file|font) size|how many pages|what page|(?:where can (?:we|i) find|copy of)|"
    r"(?:email|shorten|copy) (?:the|this|our)|(?:icon|logo) for|"
    r"proofread|(?:copy|translate|rewrite|explain) (?:this|the) (?:sentence|title|text)|"
    r"for spelling|check (?:the )?spelling|(?:for|as) (?:a |an )?(?:background|example) only|"
    r"(?<!assuming )what .{0,90} means|(?:but )?leave (?:that|it|this) to|put something together|"
    r"what (?:does|the term) .{0,90}\bmeans?|definition of|meaning of|define (?:the )?(?:word|term|phrase|expression)"
)
_QUOTE = re.compile(r"""["“”‘\x60]|(?<!\w)['’]""")

_LOGIN = r"(?:this|that|these|those|the|our|my) (?:sign ins?|logins?)"
_LOGIN_COMPARISON = re.compile(
    rf"(?:(?:(?:was|were|is|are) {_LOGIN}|(?:does|do|did) {_LOGIN} (?:look|seem)) "
    r"(?:out of character|different from the usual pattern|"
    r"(?:normal|typical|unusual|out of character) for (?:this|that|the) (?:user|account))|"
    r"what (?:did|do) (?:these|those|the|our) (?:sign ins|logins) have in common)[.?!]?"
)
_RULE_RESULTS = re.compile(
    r"(?:(?:did|(?:please )?check whether) (?:our|the|these|those) "
    r"(?:(?:sentinel and splunk|splunk and sentinel|sentinel|splunk) )?"
    r"(?:detections?|(?:alert |detection )?rules?) (?:catch|miss) (?:any |the )?(?:bundled|test|labelled|labeled) cases?|"
    r"which (?:detections?|(?:alert |detection )?rules?) missed expected matches|"
    r"how many false alarms did (?:our|the|these|those) (?:alert |detection )?rules? (?:produce|generate))[.?!]?"
)

# Ask where access originates. “If permission comes through” describes a
# condition, and “via mail” describes delivery. Neither asks about a grant.
_GRANT = r"(?:grants?|access|permissions?)"
_SOURCE_GROUP = r"(?:roles?|groups?|teams?|committees?)"
# A second question word starts an embedded question, not a grant holder.
_HOLDER_WORD = r"(?!(?:where|what|which|whether|whose|how|when|who)\b)[\w']+"
_GRANT_SUBJECT = rf"(?:{_HOLDER_WORD} ){{0,6}}{_GRANT} (?:(?:on|in|for|to|of) (?:\w+ ){{1,2}})?"
_SOURCE = (
    rf"(?:from|through|via) (?:(?:\w+ ){{0,3}}{_SOURCE_GROUP}|"
    r"(?:an? |the )?(?:direct|individual|separate|personal) (?:grant|permission))"
)
_ORIGIN = (
    # Only the question or requested explanation counts. An invoice may
    # mention where permission comes from without asking for a review.
    r"(?:(?:^|, )(?:(?:please|kindly) )?(?:(?:can|could|would|will) you )?|and )"
    r"(?:(?:tell|show)(?: me| us)? |(?:trace|explain|identify) )?(?:"
    rf"(?:which|what|whose) (?:\w+ ){{0,3}}{_SOURCE_GROUP} (?:does|do|did) {_GRANT_SUBJECT}"
    r"(?:originally )?come (?:through|via|from)|"
    rf"from (?:which|what|whose) (?:\w+ ){{1,5}}{_GRANT} (?:(?:might|may|can|could|does|did) )?comes?|"
    rf"(?:where|what|which of (?:those|these|them)) (?:does|do|did) {_GRANT_SUBJECT}"
    r"(?:originally )?come (?:directly )?from|"
    rf"(?:where|what(?= (?:this|the|that|our|these|those) )) {_GRANT_SUBJECT}"
    r"(?:originally )?(?:comes?|came) (?:directly )?from|"
    # Yes/no questions must name a source, e.g. a role or group.
    rf"(?:does|do|did|whether) {_GRANT_SUBJECT}(?:comes?|derives?) {_SOURCE})"
)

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
        _terms(r"sign ins?|logins?|authentication records|alerts?|failed attempts|failures? (?:followed by|then)"),
        _terms(
            r"reconstruct|what happened|same (?:activity|event|sequence)|back (?:that|it|this) up|"
            r"supports? or contradicts?|(?:usual|new) (?:device|location)|(?:failed|"
            r"successful) (?:sign ins?|logins?) .{0,55}(?:successful|failed|stop)|(?:timeline|"
            r"timestamps?) .{0,60}(?:show|say|match|support)|suspicious|unusual|concerning|concern|triage|"
            r"closer look|one case|related(?! (?:test )?cases)|connected|same case|"
            r"urgen(?:tly|cy)|prioriti[sz]e for (?:review|investigation)|"
            r"worth investigating|severity|corroborate[sd]?|weigh (?:\w+ ){0,4}evidence|"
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
            r"notification (?:timeline|deadlines?|requirements?|steps)|first (?:steps|shift|hour)|"
            r"communications?(?! (?:plan|outline|schedule|template)\b)|responsibilities|"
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
            r"(?:request|submit|create) and approve|(?:business|current|valid) (?:reason|justification)|"
            r"(?:no|missing|without|lacks?|needs?) (?:an? )?(?:\w+ )?sponsor|"
            r"(?:identify|name|who is) (?:the )?sponsor|"
            r"job (?:role|duties|description)|(?:scope|source) of (?:the |each )?(?:grants?|permissions?)|"
            r"(?:grant|access|permission) (?:\w+ ){0,3}(?:derived|needed|justified)|"
            rf"{_ORIGIN}|"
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
            r"what) (?:\w+ ){0,3}(?:fields|events)|capture|collect(?:ing|ion)?|"
            # "Recorded logs" describes the evidence. A request about what
            # should be recorded asks for a logging decision.
            r"(?:should|must|needs? to|ought to) (?:\w+ ){0,4}be recorded|"
            r"timestamp conventions?|instrument|emit|"
            r"(?:link|correlate) (?:\w+ ){0,4}log (?:records|entries)|common format|log fields|"
            r"(?:write|add) to (?:\w+ ){0,3}audit log|"
            r"logging (?:plan|spec(?:ification)?)|"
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
            r"contradictions|lack evidence|satisfy|sufficiency|"
            r"(?:evidence|proof|documents?|materials?|records?|examples?|paperwork|samples?|packet|checklist|logs?) "
            r"(?:\w+ ){0,3}(?:enough|sufficient)|(?:enough|sufficient) (?:proof|evidence|support|to (?:prove|show|demonstrate))|"
            r"meets? (?:the|our|"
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


# Recognition of a narrower subject permits more natural questions. Keep
# each decision beside the kind of record it describes. For example, a
# grant and a job description can establish a role mismatch, but a job
# description cannot establish this on its own.
_BRIEFS = (
    (
        "soc-analyst",
        _terms(
            r"(?:sign in|login) (?:records?|entries|events?|attempts?|history|timeline|batch|times?|locations?)|"
            r"(?:batch|sample|set|group|list|history|series) of (?:\w+ ){0,3}(?:sign ins|logins)|"
            r"alert (?:packet|timeline|details|record|queue|history)"
        ),
        _terms(
            r"stands? out|make sense of|out of character|(?:ordinary|usual) (?:activity|use|pattern)|"
            r"(?:case|alert) (?:open|be closed)|stay open|consistent story|"
            r"what can (?:we|i) conclude|(?:best|defensible) conclusion|"
            r"how seriously|triage|(?:ordinary|routine|suspicious) (?:or|based on|given)"
        ),
    ),
    (
        "incident-responder",
        _terms(
            r"outage|tabletop|service (?:interruption|failure|disruption)|incident|"
            r"(?:mock|simulated|imaginary|practice) (?:disruption|response|emergency)|"
            r"response (?:team|lead)"
        ),
        _terms(
            r"(?:keep|keeping) (?:\w+ ){1,4}informed|brief (?:our |the )?(?:leadership|managers?|management|staff)|"
            r"(?:need|want|prepare|draft|outline|create|propose|suggest|draw up|write|build|give) "
            r"(?:\w+ ){0,5}(?:(?:communication|notification|comms|handoff) (?:plan|outline|schedule|template)|status summary)|"
            r"(?:schedule|coordinate|plan|separate|timeline of|draft|send|consistent) .{0,90}"
            r"\b(?:updates?|messages?|notifications?)|(?:messages?|updates?) (?:get|go|consistent)|"
            r"plan for (?:telling|notifying)"
        ),
    ),
    (
        "sentinel-kql-engineer",
        _terms(r"kql|kusto|sentinel query"),
        _terms(
            r"(?:how (?:do|can|would) (?:i|we)|help (?:me|us)) (?:count|group|total|sum|average|aggregate)|"
            r"(?:need|give|write|show|build|produce) .{0,70}\b(?:summary|totals?|counts?) by"
        ),
    ),
    (
        "identity-specialist",
        _terms(
            r"permissions?|access (?:matrix|grid|list|rights)|role (?:chart|notes|assignments?)|"
            r"sharing matrix|grants|membership list|(?:approval|editor|write) (?:rights?|powers?|access)"
        ),
        _terms(
            r"(?:match|conflict with) .{0,50}\b(?:job|duties|responsibilities)|"
            r"(?:job|role) .{0,56}\b(?:explain|justify) .{0,30}\bgrants?|"
            r"(?:overlapping|duplicated|conflicting|unnecessary) (?:approval|editor|access|rights|permission)|"
            r"(?:rights|grants|roles|permissions) (?:are|look|seem) (?:redundant|unnecessary)|"
            r"(?:submit|create|request) and approve|see more records|end up with write access|"
            r"access (?:could|can|should) be (?:made )?narrower|change (?:the|their) own|"
            r"(?:change|edit) .{0,48}\b(?:only|view)"
        ),
    ),
    (
        "logging-architect",
        _terms(
            r"logging|log (?:design|format|layout|schema|plan|structure)|"
            r"(?:audit|service|application) (?:events?|logs?)|debug traces|event (?:fields|stream|timestamp)"
        ),
        _terms(
            r"(?:need|want|write|propose|plan|create|choose|suggest|specify|define|design|draft|recommend|review) "
            r"(?:\w+ ){0,5}(?:(?:logging|log) (?:design|format|layout|schema|structure)|"
            r"retention(?: (?:period|needs|policy|schedule))?|record lifecycle)|keeping and deleting|"
            r"(?:common|consistent) .{0,22}\btimestamps?|how long to (?:keep|retain)|"
            r"what should (?:we|i) (?:keep|store|record)"
        ),
    ),
    (
        "logging-architect",
        _terms(r"jobs?|process|application|service|dispatcher|scheduler|events?"),
        _terms(r"what should (?:\w+ ){1,5}log when|(?:events|fields) (?:should go|belong) in (?:the|its|our) logs?"),
    ),
    (
        "detection-engineer",
        _terms(
            r"detector|predictions?|model decisions?|alert (?:rules?|results)|(?:rule|alerts?) .{0,85}\blabels?|"
            r"(?:labels?|marked cases|known positives)\b.{0,85}\brule"
        ),
        _terms(
            r"(?:accuracy|precision|recall|hit rate)|(?:quality|performance) (?:score|summary|report)|"
            r"(?:how|does) .{0,55}\bperform|(?:how many|count) .{0,40}\bpositives|"
            r"(?:most|fewer|more) (?:of the )?mistakes|mostly noise|"
            r"(?:summari[sz]e|measure|report) how (?:it|they) did"
        ),
    ),
    (
        "compliance-auditor",
        _terms(
            r"audit (?:requirements?|claim|period|sample)|assessors?|"
            r"(?:met|meet|comply with) (?:the |our )?policy|"
            r"(?:evidence|assurance) (?:bundle|index|binder|packet)|"
            r"policy .{0,40}\breview|(?:exercise|practice) (?:requirements?|control)"
        ),
        _terms(
            r"(?:dates?|records?) cover|support (?:\w+ ){0,5}claim|"
            r"(?:adequate|sufficient|enough) (?:for|to)|establish|prove|"
            r"unsupported (?:items?|claims?)|(?:claims?|requirements?) (?:have|has) (?:a )?gaps?|"
            r"(?:lacks?|missing) (?:sufficient )?proof"
        ),
    ),
)


# A second sentence may refer to one record in the first. Keep this
# narrower than _BRIEFS. "What stands out?" or "Is it enough?" could
# just as easily concern a new subject. Do not resolve chains of references.
_FOLLOW_UPS = (
    (
        "logging-architect",
        _terms(r"logging|log (?:design|format|layout|schema|plan)|audit events?|event fields?|debug traces?"),
        _terms(
            r"retention (?:periods?|needs?|policy|schedule)(?:$| that| for (?:those|these|them|it))|"
            r"how long should (?:we|i) (?:keep|retain|store) "
            r"(?:(?:these|those)(?: (?:records|events|logs|fields))?|them|it)$|"
            r"(?:which ones|what) should (?:we|i) keep (?:for (?:later )?review|to (?:track|explain|trace))"
        ),
    ),
    (
        "detection-engineer",
        _terms(r"predictions?|model decisions?|rule (?:fired|triggered)|flagged (?:cases|examples)"),
        _terms(
            r"(?:quality|accuracy|performance) (?:report|summary) by class|"
            r"(?:labels? .{0,62}\b|what (?:is|was) |how (?:is|was) )(?:its|their) (?:precision|recall)|"
            r"misses and false alarms|false alarms and misses"
        ),
    ),
    (
        "identity-specialist",
        _terms(r"sharing matrix|membership list|access (?:matrix|grid)|groups? for (?:each|a) job"),
        _terms(
            r"(?:edit|change) .{0,60}\bonly .{0,32}\bview|"
            r"more access than .{0,28}\b(?:job|jobs|work|duties) (?:require|requires)"
        ),
    ),
    (
        "compliance-auditor",
        _terms(r"(?:mock|practice|sample|exercise) (?:audit|requirement|control)|policy and .{0,40}\brecord"),
        _terms(
            r"(?:packet|paperwork|records?|evidence|documents?) .{0,38}\b(?:prove|establish|enough|sufficient)|"
            r"(?:they|these|those) cover (?:the |our )?(?:full )?(?:review period|audit period|stated scope)"
        ),
    ),
    (
        "soc-analyst",
        _terms(r"alerts?|logins?|sign ins?"),
        _terms(
            r"(?:its|those|these) (?:records?|events?|entries|times?) .{0,30}\b(?:bear that out|out of character)|"
            r"keep (?:that|this|the) (?:alert|case) open$|how seriously .{0,32}\balert"
        ),
    ),
)

_SANITIZED_REPORT = _terms(
    r"saniti[sz]ed (?:\w+ ){0,3}reports?|reports? (?:is |are |has |have |already |been ){1,4}saniti[sz]ed"
)
_REDACTION = _terms(r"redactions?|masking decisions?|blacked out passages")
_SIGNOFF = _terms(
    r"sign ?off|signs? off|approv(?:e|al|ing)|(?:to|should|we|i) (?:document|record)|documenting|recording|"
    r"(?:redaction|editorial) (?:checks?|plan|checklist|review)|follow up (?:log|worksheet)"
)
_INCIDENT_REPORT = _terms(r"incident reports?")
_OTHER_TASK = _terms(
    r"translate|translation|(?:print|send|retrieve|locate|find) (?:the|this|a)|"
    r"(?:another|separate|different|unrelated|other) (?:\w+ ){0,2}(?:report|file|document|draft)"
)


def requested_outcomes(text: str) -> frozenset[str]:
    """Match short affirmative requests, leaving other text to the base router."""
    if len(text) > _MAX_TEXT or _QUOTE.search(text):
        return frozenset()
    normalized = " ".join(text.lower().replace("-", " ").replace("’", "'").split())
    if _CONTEXT_ONLY.search(normalized):
        # "Rows without dates" names a missing field. Only the whole-sentence
        # filing grammar can admit this construction. Keep every other guard
        # and never pass the rewritten sentence to the general topic scorer.
        if " without " in normalized and not _CONTEXT_ONLY.search(normalized.replace(" without ", " lacking ", 1)):
            return paperwork_outcomes(normalized.rstrip(".!?"))
        return frozenset()
    # Comparisons with generic nouns ("rules", "normal") need both a
    # specific object and a complete question. Never borrow a second clause.
    if _LOGIN_COMPARISON.fullmatch(normalized):
        return frozenset({"cops-soc-analyst"})
    if _RULE_RESULTS.fullmatch(normalized):
        return frozenset({"cops-detection-engineer"})
    # Only a complete retrospective question can supply intent here. A second
    # goal, quoted request or withdrawn review must still go through clarification.
    if re.fullmatch(
        r"(?:(?:was|were) (?:this|that|these|those|the|our|my) (?:sign ins?|logins?|alerts?) "
        r"(?:unusual|suspicious|concerning|out of place)|"
        r"(?:please )?summari[sz]e (?:the |our |this )?(?:sign in|login) (?:evidence|observations))[.?!]?",
        normalized,
    ):
        return frozenset({"cops-soc-analyst"})
    # Keep filename extensions attached. Dropping ".csv" before testing the
    # subject can make a bare upload look like an instruction to review access.
    clauses = re.split(r"[!?;]+|\.(?!\w)", normalized)
    parts = [clause.strip() for clause in clauses if clause.strip()]
    requests = [part for part in parts if _REQUEST.search(part)]
    signoff = (
        len(parts) <= 2
        and len(requests) == 1
        and _SANITIZED_REPORT.search(normalized)
        and _REDACTION.search(requests[0])
        and _SIGNOFF.search(requests[0])
        and not _OTHER_TASK.search(requests[0])
    )
    # On an editorial signoff, "incident report" identifies the document.
    # A separate incident or response plan still competes for clarification.
    subject = _INCIDENT_REPORT.sub("report", normalized) if signoff else normalized
    # An exercise log can describe a response or be the input to a
    # chronology. Only an explicit, standalone filing request settles this.
    if len(parts) == 1 and orders_exercise_records(parts[0]):
        return frozenset({"cops-forensic-collector"})
    # Short questions such as "what stands out?" can refer to anything.
    # Require the subject in the same sentence for those. The more specific
    # decisions in _PAIRS may still refer to a previously named subject.
    owners = {
        owner
        for owner, topic, goal in _PAIRS
        if topic.search(subject) and any(goal.search(request) for request in requests)
    }
    for request in requests:
        owners.update(owner for owner, topic, goal in _BRIEFS if topic.search(request) and goal.search(request))
    if signoff:
        owners.add("secrets-remediation-specialist")
    if len(parts) == 2 and requests == [parts[1]]:
        owners.update(owner for owner, topic, goal in _FOLLOW_UPS if topic.search(parts[0]) and goal.search(parts[1]))
    # Paperwork has a separate single-sentence grammar. Never borrow an
    # outcome from another clause or override an existing review request.
    if not owners and len(parts) == 1:
        return paperwork_outcomes(parts[0])
    return frozenset(f"cops-{owner}" for owner in owners)
