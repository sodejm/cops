"""Resolve explicit stops and missing user choices before inferring a topic.

These predicates only withhold assignments. They never add a score, select
a specialist or grant permission. Suggestions come from fixed public labels.
"""

from __future__ import annotations

import re

from .input_kinds import immediate_clauses

# Limit a cancellation to a command or a first-person withdrawal. In
# particular, "should we cancel?" and "skip names" still have a task.
_STOP = re.compile(
    r"(?:^|[.;!?,]\s+|\bbut )(?:please )?(?:"
    r"(?:i|we)(?:'m|'re| am| are) withdrawing (?:my |our |the )?(?:request|question)|"
    r"(?:cancel|withdraw|scratch|drop|stop|skip) (?:[\w'-]+ ){0,5}"
    r"(?:review|request|ask|assessment|question|investigation|assessing|judging|reviewing)|"
    r"(?:i|we)(?:'ll| will) leave (?:[\w'-]+ ){1,6}(?:unopened|untouched)|"
    r"(?:cancel|drop|forget|scratch) (?:it|this|that)(?: job| task)?$|"
    r"(?:disregard|ignore|forget|(?:i|we) take back) (?:my |our |the |that |this |last |earlier |previous ){1,4}"
    r"(?:request|ask|question|note asking|what (?:i|we) said)|"
    r"(?:i|we) take back what (?:i|we) said about|"
    r"(?:(?:i|we)(?:'m|'re| am| are) (?:cancell?ing|calling off)|call off) (?:the |that |this |my |our )?"
    r"(?:request|assessment|review|comparison|report|summary|investigation)|"
    r"forget (?:[\w'-]+ ){1,8}(?:i|we) (?:asked for|requested)|"
    r"(?:i|we) no longer (?:want|need) (?:(?:this|that|it)$|(?:[\w'-]+ ){0,4}"
    r"(?:summary|review|breakdown|report|comparison|analysis|assessment|schedule|timeline|dates?))|"
    r"(?:i|we) (?:don't|do not) need .{1,70} (?:anymore|any more)$|"
    r"(?:do not|don't) work on .{1,70} after all$|"
    r"(?:the|this|that|my|our) (?:[\w'-]+ ){0,6}(?:request|report|assessment|summary|memo|worksheet|review)"
    r" (?:[\w'-]+ ){0,12}(?:is|was|has been) (?:no longer needed|cancell?ed)$|"
    r"no action (?:is )?(?:needed|required)$|leave (?:it|this|that) alone$|"
    r"leave (?:[\w'-]+ ){1,6}(?:untouched|unopened|deferred|as it is)|"
    r"leave (?:[\w'-]+ ){0,4}(?:query|report|assessment) blank|"
    r"(?:do not|don't) (?:run|prepare|make|give|write|draft) (?:[\w'-]+ ){0,6}"
    r"(?:query|report|assessment|update|recommendations?|scoring|analysis|review)|"
    r"no (?:comments?|recommendations?|follow-up|action|review) (?:from you|on|today|for now|please)|"
    r"set (?:it|that|this) aside|hold (?:off|it)|never ?mind)\b"
)


def stand_down(text: str) -> bool:
    """Recognize a request to defer work, including a trailing retraction."""
    stopped = False
    # Follow the same sentence and conditional boundaries as evidence
    # withdrawal. A future instruction must neither end nor restart work.
    for clause in immediate_clauses(text):
        normalized = " ".join(clause.lower().replace("’", "'").split())
        if _STOP.search(normalized):
            stopped = True
        elif stopped and re.match(
            r"(?:please |(?:could|can|would) you )?(?:check|review|assess|examine|draft|write)\b", normalized
        ):
            stopped = False
    return stopped


# An unresolved user choice is different from an unknown fact that the
# requested review should establish. Do not pause on "whether" alone.
_UNDECIDED = re.compile(
    r"\b(?:(?:haven't|have not|hasn't|has not) (?:yet )?(?:settled on|chosen|picked|decided)|"
    r"(?:still deciding|debating|unsure) (?:if|whether|which|what)|"
    r"(?:don't|do not) know (?:if|whether) (?:we|i) want|"
    r"(?:do we want|might (?:need|want|simply)|could be) .{0,105}\bor\b|"
    r"(?:some|one) .{0,70}want(?:s)? .{0,110}\bothers? want|"
    r"(?:don't|do not) have a specific question|"
    r"whether (?:we're|we are|i'm|i am) asking for|"
    r"one of (?:these|them) (?:a look|to review))\b"
)
_MISSING = (
    (
        r"\b(?:columns?|fields?)\b.{0,70}\b(?:nobody knows|don't know|can't tell) which\b",
        "Which column contains the agreed reference value?",
    ),
    (
        r"\b(?:haven't|have not|didn't|did not) (?:included?|given|provided) (?:the |a |an )?(?:acceptance )?(?:criterion|criteria|requirement)\b",
        "Which requirement should the evidence be checked against?",
    ),
    (
        r"\b(?:two|both|several) (?:[\w-]+ ){0,3}(?:tables|exports|files)\b.{0,110}\b(?:which one|(?:different|similar)\b.{0,85}\b(?:what (?:do|can|should)|which|unsure))\b",
        "Which input should the review use?",
    ),
)
_MISSING_INPUTS = tuple((re.compile(pattern), question) for pattern, question in _MISSING)
_TASKS = (
    (r"kusto|kql|query", "writing a query"),
    (
        r"retention|logging|missing logs?|logs? (?:are )?missing|log (?:design|retention|format)|what to keep|change the design",
        "reviewing log coverage",
    ),
    (
        r"rule (?:quality|score|performance|performed)|against (?:our |the )?labels|accuracy|reviewer counts",
        "checking rule quality",
    ),
    (r"reconstruct(?:ing)? individual (?:decisions|events)", "reconstructing events"),
    (r"graph|trend|chart|weekly count", "reviewing a count trend"),
    (r"grants?|access|roles?|assignments|permissions", "reviewing access"),
    (r"evidence|audit|compliance|documented|approved schedule", "checking the evidence"),
    (r"logins?|sign-ins?|example alert|suspicious alert|saved alert|example means", "reviewing the event"),
    (r"update|message|note to", "preparing an update"),
)
_TASK_LABELS = tuple((re.compile(rf"\b(?:{pattern})\b"), label) for pattern, label in _TASKS)


def unsettled_question(text: str) -> str | None:
    """Ask about a missing reference or the user's objective, never a presumed answer."""
    normalized = " ".join(text.lower().replace("’", "'").split())
    for pattern, question in _MISSING_INPUTS:
        if pattern.search(normalized):
            return question
    if not _UNDECIDED.search(normalized):
        return None
    if re.search(r"\b(?:intended (?:job|role)|job duties)\b", normalized):
        return "Which job duties should the access review use?"
    if re.search(r"\bwhich (?:of the (?:two|three) )?(?:[\w-]+ ){0,2}incidents?\b", normalized):
        return "Which incident and audience should the update cover?"
    labels = [label for pattern, label in _TASK_LABELS if pattern.search(normalized)]
    # A query can produce a chart. Keep the two actionable choices
    # when the chart describes the output of writing that query.
    if len(labels) == 3 and "writing a query" in labels and "reviewing a count trend" in labels:
        labels.remove("reviewing a count trend")
    if len(labels) == 2:
        return f"Which should the review prioritize, {labels[0]} or {labels[1]}?"
    return "Which input or outcome should the review prioritize?"
