"""Offline defensive evidence categories used to clarify ambiguous requests."""

from __future__ import annotations

import re
from collections.abc import Iterator

# Map operator vocabulary to registry IDs. Descriptions help users redact and
# describe an artifact without pasting its contents into the request.
_INPUT_GUIDANCE = {
    "source-diff": (
        "cops-appsec-engineer",
        ("pull request diff", "pr diff", "source diff", "code diff"),
        "A redacted code diff and a description of the behavior that changed.",
    ),
    "alert": (
        "cops-soc-analyst",
        (
            "siem alert",
            "alert export",
            "sign in alert",
            "login alert",
            "sign in records",
            "sign in export",
            "login export",
            "sign in activity",
            "sign in evidence",
            "sign in file",
            "login records",
            "sign in logs",
        ),
        "A redacted alert or sign-in summary, its time window, and the reason for review.",
    ),
    "incident-timeline": (
        "cops-incident-responder",
        ("incident timeline", "security incident report", "cyber incident report", "ransomware report"),
        "A redacted timeline, known impact, and any containment already performed.",
    ),
    "detection-rule": (
        "cops-detection-engineer",
        ("detection rule", "sigma rule", "yara rule"),
        "A redacted rule, its data source, and the behavior it should detect.",
    ),
    "sentinel-query": (
        "cops-sentinel-kql-engineer",
        ("sentinel kql query", "kql query", "sentinel query"),
        "The redacted query, expected result, and any relevant table names.",
    ),
    "policy-document": (
        "cops-compliance-auditor",
        ("policy document", "control matrix"),
        "The relevant policy excerpt or control IDs and the intended audit outcome.",
    ),
}

INPUT_KINDS = tuple(_INPUT_GUIDANCE)


_KIND_BY_PHRASE = {phrase: kind for kind, (_, phrases, _) in _INPUT_GUIDANCE.items() for phrase in phrases}
_EVIDENCE_PHRASE = re.compile(r"\b(?:" + "|".join(map(re.escape, _KIND_BY_PHRASE)) + r")\b")
# A cancellation must introduce a task, not occur inside a question such
# as "tell me whether to stop the investigation". Keep the lead-in shared
# with clause splitting so "and could you please cancel" starts a new task.
_DIRECTIVE_PREFIX = (
    r"(?:(?:please|kindly|now|just|actually|then|(?:can|could|would|will)\s+you|"
    r"(?:i|we)\s+(?:want|need)(?:\s+you)?\s+to|i\s+(?:would|d)\s+like\s+to|i|we)\s+){0,3}"
)
_WITHDRAWN = re.compile(
    _DIRECTIVE_PREFIX + r"(?:"
    r"(?:do not|don ?t|no longer (?:want|need)(?: help| to)?) "
    r"(?:review|check|investigate|triage|analy[sz]e|look at|triaging|reviewing|investigating)"
    r"|(?:cancel|withdraw|stop|skip|hold off(?: on)?) "
    r"(?:(?:this|that|the|all|my|our|any) )?(?:review|analysis|investigation|request|task|triage|reviewing|checking)"
    r"|(?:skip|cancel|withdraw) (?:(?:the|this|that|my|our) )?(?:" + _EVIDENCE_PHRASE.pattern + r")"
    r"|(?:cancel|never mind|no action)(?: please)?$"
    r"|never mind(?: about)? (?:reviewing|checking|investigating|the review)"
    r")\b"
)
_WITHDRAWAL_ASSERTION = re.compile(
    r"(?:(?:the|this|that|my|our|your) )?(?:request|review|investigation|task)"
    r"(?: (?:of|for) (?:(?:the|this|that|my|our) )?" + _EVIDENCE_PHRASE.pattern + r")?"
    r" (?:is |was |has been )?(?:cancelled|canceled|withdrawn)\b"
)
_GENERIC_REQUEST_WORDS = frozenset(
    "a an and at can check could examine for have help i inspect look me my our please "
    "some take the these this with would you".split()
)


_WITHDRAW_RESPONSE = re.compile(
    r"^(?:please )?(?:do not|don t|dont|cancel|stop|hold off on|skip) "
    r"(?:(?:start|coordinate|begin|plan|initiate|review|the|our|any) ){0,3}incident (?:response|recovery)\b"
)
# A restriction on starting recovery can be followed by a separate review
# request. Match an affirmative clause, not a negated verb or a document name.
_REVIEW_CLAUSE = re.compile(
    r"(?:[;,.!?\n]+|\b(?:but|instead|first|yet)\b)\s*"
    r"(?:(?:but|instead|first|please|could you|can you|would you)\s+){0,3}"
    r"(?:review|check|assess|evaluate|look at)\b",
    re.IGNORECASE,
)
_DOCUMENT_INTRO = re.compile(
    r"^(?:i have|we have|here is|attached is) (?:the |a |our |my )?incident (?:response|recovery) "
    r"(?:plan|document|report|file)(?: (?:would you like|do you need|which section)\b.*)?$"
)


def incident_pause(query: str) -> str | None:
    """Recognize explicit withdrawals and document introductions before inferring a response task."""
    words = " ".join(re.findall(r"[a-z0-9]+", query.lower()))
    if _WITHDRAW_RESPONSE.search(words) and not _REVIEW_CLAUSE.search(query):
        return "The incident response request was withdrawn."
    if _DOCUMENT_INTRO.fullmatch(words) and not _REVIEW_CLAUSE.search(query):
        return "The document was introduced without a review objective."
    return None


# Use the same request grammar for splitting clauses and reopening a review.
# Otherwise "and can you check B?" can inherit a withdrawal aimed only at A.
_REVIEW_REQUEST = (
    r"(?:(?:please|could\s+you|can\s+you|would\s+you)\s+){0,2}"
    r"(?:review|check|investigate|triage|analy[sz]e|assess|evaluate|look\s+at)\b"
)
_REVIEW_TASK = re.compile(r"^" + _REVIEW_REQUEST)

_TASK_SENTENCE = re.compile(r"[;.!?\n]+|\b(?:but|instead|however)\b", re.IGNORECASE)
_CONDITION = re.compile(r"\b(?:if|unless|when|provided that|in case)\b", re.IGNORECASE)

# "Check if X happened" and "check Y to determine if X happened"
# describe the question under review. A bare "if" after the evidence
# instead qualifies the task. Match only the question marker, keeping
# any later condition visible to the task boundary check.
_REVIEW_QUESTION = re.compile(
    rf"(?:^\s*{_REVIEW_REQUEST}|\b(?:to|and)\s+"
    r"(?:see|determine|assess|establish|identify|verify|confirm|decide|find\s+out|tell\s+(?:me|us)))"
    r"\s+(?:if|when)\b",
    re.IGNORECASE,
)

# Keep lists of evidence together. Split coordinated requests only when
# the next clause starts a task, so "do not review A or B" cancels both.
_TASK_BOUNDARY = re.compile(
    r"(?:,|\b(?:and|then)\b)\s*"
    rf"(?={_CONDITION.pattern}|{_REVIEW_REQUEST}|{_DIRECTIVE_PREFIX}"
    r"(?:do not|don['’]?t|no longer|cancel|withdraw|skip|stop|hold off|never mind|no action)\b)",
    re.IGNORECASE,
)


def _immediate_clauses(query: str) -> Iterator[str]:
    """Keep current instructions separate from conditional stops and restarts."""
    for sentence in _TASK_SENTENCE.split(query):
        for clause in _TASK_BOUNDARY.split(sentence):
            # A condition can precede or follow the action. Keep it attached
            # across commas and coordinated verbs until a new independent task.
            if _CONDITION.search(_REVIEW_QUESTION.sub("", clause)):
                break
            yield clause


def _withdrawn_kinds(query: str, kinds: tuple[str, ...]) -> tuple[set[str], bool]:
    """Track the latest explicit task per kind and whether any task was withdrawn."""
    withdrawn: set[str] = set()
    saw_withdrawal = False
    for clause in _immediate_clauses(query):
        words = " ".join(re.findall(r"[a-z0-9]+", clause.lower()))
        targets = {_KIND_BY_PHRASE[phrase] for phrase in _EVIDENCE_PHRASE.findall(words)}
        # "Don't cancel" preserves the task. A separate refusal still applies.
        if _WITHDRAWN.match(words) or _WITHDRAWAL_ASSERTION.match(words):
            # An unqualified cancellation pauses every kind, including
            # later mentions. Only an explicit new review can restore one.
            withdrawn.update(targets or kinds)
            saw_withdrawal = True
        elif _REVIEW_TASK.match(words):
            # A new review can use the same evidence kind as a canceled one.
            # A bare mention of another document cannot reopen that review.
            withdrawn.difference_update(targets)
    return withdrawn, saw_withdrawal


def describe_evidence(query: str) -> tuple[tuple[str, ...], bool, bool]:
    """Return evidence categories, an open-ended goal flag and an explicit withdrawal flag."""
    normalized = " ".join(re.findall(r"[a-z0-9]+", query.lower()))
    phrases = _EVIDENCE_PHRASE.findall(normalized)
    kinds = tuple(dict.fromkeys(_KIND_BY_PHRASE[phrase] for phrase in phrases))
    # Pause inference even when another review survives. Its evidence can
    # guide clarification without sending canceled text to a classifier.
    saw_withdrawal = False
    if {"alert", "incident-timeline"}.intersection(kinds):
        withdrawn, saw_withdrawal = _withdrawn_kinds(query, kinds)
        kinds = tuple(kind for kind in kinds if kind not in withdrawn)
    remaining = set(_EVIDENCE_PHRASE.sub(" ", normalized).split())
    return kinds, bool(kinds) and remaining <= _GENERIC_REQUEST_WORDS, saw_withdrawal


def input_guidance(kinds: tuple[str, ...]) -> dict[str, str]:
    """Return matched specialist IDs and the evidence they can use."""
    if any(kind not in _INPUT_GUIDANCE for kind in kinds):
        raise ValueError("Choose one of the supported routing input kinds.")
    return {_INPUT_GUIDANCE[kind][0]: _INPUT_GUIDANCE[kind][2] for kind in kinds}
