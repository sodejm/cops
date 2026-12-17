"""Recognize task intent and normalize opt-in, whole-request triggers.

Request keys compare complete phrases. Qualifiers must agree with the
subject. Keep unknown text, negation, quotes and additional goals in the key so
a sentence containing a familiar task does not inherit its score.
"""

from __future__ import annotations

import re
from functools import lru_cache

REQUEST_PREFIX = "request: "
_LEAD_IN = re.compile(
    r"^(?:(?:please,?|kindly,?|(?:can|could|would|will) you|help(?: me| us)?|"
    r"(?:i|we) (?:need|want)(?: you)? to|(?:i|we) would like to) ){1,3}"
)
_TASK_VERB = (
    r"(?:review|check|investigate|triage|analy[sz]e|assess|evaluate|examine|look (?:at|into)|"
    r"compare|prepare|draft|write|make|build|create|design|plan|perform|coordinate)"
)
_NEGATIVE_TASK = re.compile(rf"^(?:do not|don['’]?t|not|never) {_TASK_VERB}\b")
_QUOTED_TASK = re.compile(
    r"^(?:translate|rewrite|rephrase|paraphrase|explain|copy)\b"
    r"(?: (?:this(?: (?:text|sentence|title))?|the (?:text|sentence|title)))?"
    r""" *:? *["'“‘\x60]"""
)
_ALTERNATIVE_TASK = re.compile(rf"\bor (?:please )?(?={_TASK_VERB} \w)")


# Distinguish missing instructions about the input or scope from requests
# to discover a fact in the selected evidence ("which grants are too broad?").
_MISSING_TARGET = re.compile(
    r"\b(?:"
    r"(?:can't|cannot|can not|don't|do not) (?:remember|recall)"
    r"(?= (?:which|what) (?:version|export|file|draft|revision|row|one|input|data ?set|source|"
    r"scope|account|group|shift|period|time (?:period|range|window)|date range|report|metric)\b)|"
    r"(?:don't|do not) know(?= (?:which|what) (?:version|export|file|draft|revision|one|input)\b)|"
    r"(?:can't|cannot|can not) tell(?= which (?:version|export|file|draft|revision|row|one|input)\b)|"
    r"left out|forgot|(?:haven't|have not) heard|"
    r"(?:haven't|have not|hadn't|had not) (?:yet )?(?:chosen|picked|decided|settled on|selected)|"
    r"(?:notes?|ticket|request|instructions?|brief|they) (?:don't|do not|doesn't|does not|didn't|did not) "
    r"(?:say|specify|mention|identify)"
    r") (?:which|what)\b|"
    r"\b(?:duties|requirements|expected permissions|input files|criteria) "
    r"(?:aren't|are not|weren't|were not) (?:specified|listed|provided|available)\b"
)


# A dashboard or workbook is a destination, not an aggregation. Retain
# edit requests for an existing query and requests naming an actual metric.
_UNSET_SCOPE = re.compile(
    r"\b(?:(?:do not|don't) know which (?:data ?set|unit|source|metric|account|report|period)|"
    r"(?:both|two) (?:possible |different )?(?:metrics|periods|versions|breakdowns) .{0,50}no decision|"
    r"(?:still |have to |need to )choose (?:one|between)|"
    r"(?:we|i) (?:still )?(?:need|have) to (?:choose|pick|decide)|"
    r"(?:requirements|instructions|versions|reviewers) .{0,90}(?:conflict|contradict|disagree)|"
    r"(?:one|a) reviewer says .{0,130}(?:another|the other) says|"
    r"(?:instructions|versions|options) (?:are )?(?:both )?marked current|"
    r"(?:which|what) (?:one|period|version) should (?:we|i) (?:choose|use))\b"
)
_VAGUE_RESULT = re.compile(r"\b(?:show|report|display|pull) (?:me )?(?:some |the |our )?(?:numbers|figures|stats)\b")
_AGGREGATION = re.compile(
    r"\b(?:counts?|totals?|group(?:ed)?|sum|averages?|mean|median|max(?:imum)?|min(?:imum)?|per|by)\b"
)


def missing_target(text: str) -> bool:
    """Detect an explicit unresolved choice before offering a specialist."""
    normalized = " ".join(text.lower().replace("’", "'").split())
    if _MISSING_TARGET.search(normalized) or _UNSET_SCOPE.search(normalized):
        return True
    return bool(
        re.search(r"\b(?:kusto|kql|sentinel)\b", normalized)
        and _VAGUE_RESULT.search(normalized)
        and not _AGGREGATION.search(normalized)
    )


def withheld_task(text: str) -> str | None:
    """Stop legacy topic matches from assigning a declined or quoted task."""
    action = _LEAD_IN.sub("", " ".join(text.lower().split()))
    if _NEGATIVE_TASK.match(action):
        return "The requested action was declined."
    # Translating an aggregation *into* query syntax is authorship. Preserve
    # the usual pause for editing, quotations, or a different target language.
    first, *context = re.split(r"(?<=[?.!]) ", action, maxsplit=1)
    if re.fullmatch(
        r"translate (?:[\w-]+ ){1,14}into (?:a |an )?(?:kql|kusto|sentinel) query"
        r"(?: for(?: (?!into\b)[\w-]+){1,6})?[?.!]?",
        first,
    ) and (
        not context
        or re.match(r"^(?:it|the (?:summary|report|table)) (?:groups?|shows?|contains?|lists?)\b", context[0])
    ):
        return None
    if re.match(r"^(?:translate|rephrase|proofread) (?:this|the|these|my|our)\b", action):
        return "The request concerns only the wording of supplied text."
    if _QUOTED_TASK.match(action):
        if action.startswith(("explain", "copy")):
            return "The request concerns the wording of quoted text."
        return "The quoted text is being edited or translated."
    return None


# A choice can be phrased as two activities or as a question about the
# subject of a review. Alternatives within one task ("syntax or spelling")
# should not require a new decision about the task itself.
_ACTIVITY = re.compile(
    r"\b(?:auditing|checking|reviewing|collecting|preparing|investigating|assessing|tracing|"
    r"audit|review|investigation|assessment)\b"
)
_PRIORITY = re.compile(
    r"\b(?:equal (?:priority|attention|weight)|two (?:different|separate) (?:tasks|reviews|requests)|"
    r"neither (?:one )?(?:has priority|comes first))\b"
)
_ADDITIONAL_AUDIT = re.compile(r"\band audit whether\b.{1,160}\bas well\b")
_SECOND_REQUEST = re.compile(rf"\b(?:and also|(?:i|we) also (?:need|want) you to) (?=(?:{_TASK_VERB}|audit|answer) )")
_ABOUT = re.compile(r"\b(?:is (?:it|this|that)|(?:this|it|that) is) about ")
_BETWEEN = re.compile(r"\b(?:choose|decide|pick) between ")
_REVIEW_SUBJECTS = (
    re.compile(r"\b(?:access|permissions?|grants?|roles?)\b"),
    re.compile(r"\b(?:audit|evidence|compliance)\b"),
    re.compile(r"\b(?:logging|retention)\b"),
    re.compile(r"\b(?:sign[ -]?in|login|alert|incident)\b"),
    re.compile(r"\b(?:sentinel|kql|rule|query)\b"),
)


def _distinct_subjects(first: str, second: str) -> bool:
    """Require two recognizable subjects without a common review topic."""
    left = {topic for topic in _REVIEW_SUBJECTS if topic.search(first)}
    right = {topic for topic in _REVIEW_SUBJECTS if topic.search(second)}
    return bool(left and right and left.isdisjoint(right))


def competing_tasks(text: str) -> bool:
    """Detect requests that explicitly leave the order or subject undecided."""
    action = " ".join(text.lower().split())
    if _PRIORITY.search(action) or _ADDITIONAL_AUDIT.search(action):
        return True
    if choice := _BETWEEN.search(action):
        first, _, second = action[choice.end() :].partition(" and ")
        if _ACTIVITY.search(first) and _ACTIVITY.search(second):
            return True
    if subject := _ABOUT.search(action):
        first, _, second = action[subject.end() :].partition(" or ")
        if _distinct_subjects(first, second):
            return True
    if another := _SECOND_REQUEST.search(action):
        return _distinct_subjects(action[: another.start()], action[another.end() :])
    return False


def alternative_tasks(text: str) -> list[str]:
    """Separate up to three explicit tasks, retaining an overflow marker."""
    action = _LEAD_IN.sub("", " ".join(text.lower().split()))
    if not re.match(rf"^{_TASK_VERB}\b", action):
        return []
    # The clarification UI has three slots. Never score an unbounded list of
    # alternatives or silently hide the last one.
    parts = _ALTERNATIVE_TASK.split(action, maxsplit=3)
    return [part.strip(" ,.") for part in parts] if len(parts) > 1 else []


_DETERMINERS = frozenset("a an the my our this these".split())
_SPELLINGS = {
    "application": "app",
    "applications": "apps",
    "sign-in": "login",
    "sign-ins": "logins",
    "unusual": "suspicious",
    "unexpected": "suspicious",
    "odd": "suspicious",
    "unfamiliar": "suspicious",
    "warning": "alert",
    "notification": "alert",
    "handover": "handoff",
    "soc2": "soc 2",
    "identity provider login history": "login history",
    "identity provider sign-in history": "login history",
    "sign in": "login",
    "sign ins": "logins",
    "signed in": "logged in",
    "microsoft entra": "entra",
    "microsoft sentinel": "sentinel",
    "security incident response": "incident response",
}
# End punctuation is common before a follow-up question. Keep hyphenated
# compounds distinct so a word inside "non-sign-ins" cannot supply a subject.
_TERMS = re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, _SPELLINGS)) + r")(?![\w-])")
# Only a leading verb is interchangeable. An incident review and a request
# to plan a review may have different goals.
_REVIEW = re.compile(r"^(?:look into|look through|investigate|triage|check|assess|evaluate|examine|analy[sz]e) ")
_CREATE = re.compile(r"^(?:prepare|draft|write|make|build|put together|(?:i|we) (?:want|need)) ")
_SUPPLIED = r"(?: (?:attached|redacted|offline|local|supplied|provided|exported)){0,3}"
_SOURCE = r" (?:from|with|using)(?: only)?" + _SUPPLIED
_LOGIN_RECORDS = (
    r"(?:csv(?: of authentication events)?|file|export|(?:entra |account )?login (?:records?|history|logs|export)"
    r"|(?:authentication|entra) (?:records|logs)|identity activity report|activity log|account history)"
)
# Only an explicit account source supplies context across sentences.
# In particular, a generic attachment or CSV has no subject of its own.
_LOGIN_SUBJECT = (
    _SUPPLIED + r" (?:(?:entra |account )?login (?:records?|history|export|logs|alert)"
    r"|identity alert(?: from queue)?|authentication (?:records|logs)"
    r"|alert about suspicious login location(?: for (?:work )?account)?"
    r"|export of (?:yesterday's )?(?:microsoft |entra )?logins)"
)
_LOGIN_CONTEXT = re.compile(
    r"^(?:(?:i have|we have|here is|here are|i received)"
    + _LOGIN_SUBJECT
    + r"|account logged in from abroad(?: while i was asleep)?|login came from suspicious country)\. "
)
_LOGIN_POSTSCRIPT = re.compile(r"\? here (?:is|are)" + _LOGIN_SUBJECT + r"$")
_LOGIN_PREFIX = re.compile(r"^in" + _SUPPLIED + " " + _LOGIN_RECORDS + ", ")
_LOGIN_INPUT = re.compile(
    r" (?:in|from|with|using)(?: only)?" + _SUPPLIED + " " + _LOGIN_RECORDS + r"(?: i (?:attached|supplied))?$"
)
_LOGIN_FOLLOW_UP = re.compile(
    r" and (?:(?:identify missing evidence|tell me what evidence is missing)|(?:prepare|write) (?:analyst )?handoff)$"
)
_ACCOUNT = re.compile(r" (?:on|for) (?:work |corporate )?account$")
_BREACH = (
    r"(?:confirmed |suspected )?(?:data |security )?breach"
    r"(?: of (?:payroll|email|production|billing|customer) system)?"
)
_INCIDENT_INPUT = re.compile(r"(?: for (?:team|company|" + _BREACH + ")|" + _SOURCE + r" incident notes)$")
_INCIDENT_CONTEXT = re.compile(
    r"^(?:(?:we|company|team) (?:just )?declared (?:security )?incident|"
    r"(?:laptop|device)(?: with business records)? was (?:lost|stolen)|"
    r"(?:primary mailbox|production system|account) was compromised(?: morning)?|"
    r"(?:employee|someone) clicked suspicious link(?: at work)?|"
    r"we sent private records to wrong recipient|help desk reported possible data breach)"
    r"(?:\. | and )"
)
_SAMPLES = re.compile(_SOURCE + r" (?:samples|sample events|test set)$")


def _action(words: str) -> str:
    """Fold a request verb only at the beginning of an action."""
    return _REVIEW.sub("review ", _CREATE.sub("create ", _LEAD_IN.sub("", words + " ").rstrip()))


def _login_action(words: str) -> str:
    """Allow only a known source and a related handoff or evidence question."""
    action = _LOGIN_FOLLOW_UP.sub("", words)
    action = _LOGIN_INPUT.sub("", action)
    action = re.sub(r"^create timeline for user's ", "create timeline of ", action)
    action = re.sub(r"^review login evidence i (?:supplied|attached) ", "review login evidence ", action)
    # Removing "on my account" from "why did the alert fire on my account"
    # would give a generic alert the same weight as an explicit login question.
    if "login" in action or "logged in" in action:
        return _ACCOUNT.sub("", action)
    return action.replace(" on work account", " on account")


def _key(words: str, *, subject: str = "") -> tuple[str, str] | None:
    """Require two terms and keep contextual evidence separate from literal text."""
    if len(re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)*", words)) < 2:
        return None
    return subject, words


def request_key(text: str) -> tuple[str, str] | None:
    """Retain the whole task apart from explicit courtesies, aliases and known qualifiers."""
    words = " ".join(text.lower().split()).removesuffix("?").removesuffix(".").removesuffix("!")
    words = _TERMS.sub(lambda match: _SPELLINGS[match[0]], words)
    words = " ".join(word for word in words.split() if word not in _DETERMINERS)
    if login := _LOGIN_CONTEXT.match(words):
        return _key(_action(words[login.end() :]), subject="login")
    if source := _LOGIN_POSTSCRIPT.search(words):
        return _key(_action(words[: source.start()]), subject="login")
    context = _INCIDENT_CONTEXT.match(words)
    if context:
        # Scope short actions to an explicit incident. "Organize the response
        # team" alone could describe many unrelated activities.
        action = _action(words[context.end() :])
        if "incident" not in action:
            return _key(_INCIDENT_INPUT.sub("", action), subject="incident")
        words = action
    elif source := _LOGIN_PREFIX.match(words):
        # A source can precede a second courtesy and the main action. Keep
        # generic sources from turning unrelated goals into strong matches.
        action = _action(words[source.end() :])
        if not re.search(r"\b(?:logins?|logged in|alert|account)\b", action):
            return _key(words)
        words = action
    else:
        words = _action(words)
    if "login" in words or "logged in" in words or "alert" in words:
        words = _login_action(words)
    elif "incident" in words:
        words = _INCIDENT_INPUT.sub("", words)
    elif "detection" in words:
        words = _SAMPLES.sub("", words)
    elif "audit" in words:
        words = words.removesuffix(" for team")
    if words.startswith("coordinate response to "):
        words = words.removesuffix(", including containment and recovery")
    return _key(words)


@lru_cache(maxsize=512)
def registered_key(phrase: str) -> tuple[str, str] | None:
    """Cache public registry phrases only. Never retain a user's request."""
    return request_key(phrase)
