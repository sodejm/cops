"""Deterministic specialist routing with fail-closed optional classification."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, replace
from difflib import SequenceMatcher
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
from typing import Protocol

from ._boundaries import stand_down, unsettled_question
from ._outcomes import requested_outcomes
from ._requests import (
    REQUEST_PREFIX,
    alternative_tasks,
    competing_tasks,
    missing_target,
    registered_key,
    request_key,
    withheld_task,
)
from .catalog import get_specialist, load_specialists_registry
from .features import RoutingFeatures, extract_routing_features
from .input_kinds import INPUT_KINDS, describe_evidence, incident_pause, input_guidance
from .models import RoutingCandidate, RoutingDecision, SpecialistProfile
from .triad import assemble_triad_plan

MIN_ROUTE_CONFIDENCE = 0.65
MIN_LEAD_GAP = 0.15
_REQUEST_SCORE = 8.0


@dataclass(frozen=True)
class ClassifierRequest:
    """Privacy-preserving input for an explicitly configured optional classifier."""

    model: str
    deadline_ms: int
    token_budget: int
    features: dict[str, object]
    registered_specialist_ids: tuple[str, ...]


@dataclass(frozen=True)
class ClassifierResponse:
    """A classifier's bounded selection from the registered identifiers."""

    specialist_id: str
    confidence: float
    reason: str = "Optional classifier selected a registered specialist"
    tokens_used: int = 0


class OptionalClassifier(Protocol):
    def __call__(self, request: ClassifierRequest) -> ClassifierResponse: ...


def _bounded_classification(classifier: OptionalClassifier, request: ClassifierRequest) -> ClassifierResponse:
    """Bound caller latency even if an adapter ignores its provider deadline.

    Adapters must also enforce the supplied deadline and token budget at the
    provider. Python cannot forcibly cancel a provider call in another thread;
    late results are discarded and never authorize or execute an action.
    """
    result: Queue[object] = Queue(maxsize=1)

    def invoke() -> None:
        try:
            result.put(classifier(request))
        except Exception:
            result.put(None)

    Thread(target=invoke, name="cops-optional-classifier", daemon=True).start()
    try:
        value = result.get(timeout=request.deadline_ms / 1000)
    except Empty:
        raise TimeoutError from None
    if not isinstance(value, ClassifierResponse):
        raise ValueError("invalid_classifier_response")
    return value


def _tokens(text: str) -> tuple[str, ...]:
    """Extract the lower-case terms used by lexical and artifact scoring."""
    return tuple(re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)*", text.lower()))


def _triggers(profile: SpecialistProfile) -> tuple[str, ...]:
    """Use legacy keywords only for profiles with no canonical symptom list."""
    return profile.symptom_triggers or profile.intent_keywords


def _is_request(profile: SpecialistProfile, trigger: str) -> bool:
    """Only canonical symptoms opt into request syntax. Legacy keywords remain literal."""
    return bool(profile.symptom_triggers) and trigger.startswith(REQUEST_PREFIX)


def _document_terms(profile: SpecialistProfile) -> tuple[str, ...]:
    """Keep complete requests out of the corpus used for partial matches."""
    parts = (
        *(term for term in _triggers(profile) if not _is_request(profile, term)),
        *profile.artifact_triggers,
        *profile.example_prompts,
        profile.domain,
        profile.description,
        *profile.skills,
        *profile.tools,
    )
    return _tokens(" ".join(parts))


def _bm25_scores(query_tokens: tuple[str, ...], profiles: list[SpecialistProfile]) -> dict[str, float]:
    """Return standard BM25 relevance scores over the registered profile corpus."""
    documents = {profile.id: _document_terms(profile) for profile in profiles}
    lengths = {profile_id: len(terms) for profile_id, terms in documents.items()}
    average_length = sum(lengths.values()) / max(1, len(lengths))
    document_frequency: Counter[str] = Counter()
    for terms in documents.values():
        document_frequency.update(set(terms))

    scores: dict[str, float] = {}
    query_counts = Counter(query_tokens)
    for profile_id, terms in documents.items():
        term_counts = Counter(terms)
        score = 0.0
        for term, query_frequency in query_counts.items():
            frequency = term_counts[term]
            if not frequency:
                continue
            inverse_frequency = math.log(
                1.0 + (len(documents) - document_frequency[term] + 0.5) / (document_frequency[term] + 0.5)
            )
            denominator = frequency + 1.2 * (1.0 - 0.75 + 0.75 * lengths[profile_id] / average_length)
            score += query_frequency * inverse_frequency * frequency * 2.2 / denominator
        scores[profile_id] = score
    return scores


def _fuzzy_score(query: str, trigger: str) -> float:
    """Conservatively match a trigger against same-sized query word windows."""
    trigger_tokens = _tokens(trigger)
    query_tokens = _tokens(query)
    if not trigger_tokens or len(trigger_tokens) > len(query_tokens):
        return 0.0
    width = len(trigger_tokens)
    target = " ".join(trigger_tokens)
    ratio = max(
        SequenceMatcher(None, target, " ".join(query_tokens[index : index + width])).ratio()
        for index in range(len(query_tokens) - width + 1)
    )
    return ratio if ratio >= 0.88 else 0.0


def _candidate_scores(
    query: str,
    profiles: list[SpecialistProfile],
    features: RoutingFeatures,
    outcomes: frozenset[str] = frozenset(),
) -> list[RoutingCandidate]:
    """Score each profile, counting a complete request at most once per owner."""
    query_lower = query.lower()
    request = request_key(query)
    query_tokens = set(_tokens(query))
    feature_labels = set(features.labels)
    bm25 = _bm25_scores(_tokens(query), profiles)
    raw: list[tuple[float, list[str], SpecialistProfile]] = []

    for profile in profiles:
        score = min(5.0, bm25[profile.id])
        reasons: list[str] = []
        if score >= 0.75:
            reasons.append(f"BM25 relevance {score:.2f}")

        request_matched = False
        for trigger in _triggers(profile):
            if _is_request(profile, trigger):
                phrase = trigger.removeprefix(REQUEST_PREFIX)
                if request and not request_matched and registered_key(phrase) == request:
                    score += _REQUEST_SCORE
                    # A longer example may include a follow-up the user did not request.
                    reasons.append(f"Matched complete request for {profile.display_name}.")
                    request_matched = True
                continue
            lowered = trigger.lower()
            if lowered in query_lower:
                # A complete multi-word canonical symptom is sufficient evidence
                # to clear the default confidence threshold even in a one-profile
                # registry. Single words remain supporting evidence only.
                weight = 8.0 if " " in lowered else 2.5
                score += weight
                reasons.append(f"Matched symptom trigger '{trigger}'")
            elif len(lowered) >= 5:
                ratio = _fuzzy_score(query_lower, lowered)
                if ratio:
                    score += 2.0 * ratio
                    reasons.append(f"Fuzzy symptom trigger '{trigger}' ({ratio:.2f})")

        if not request_matched and profile.id in outcomes:
            score += _REQUEST_SCORE
            reasons.append(f"Matched topic and requested outcome for {profile.display_name}.")

        for trigger in profile.artifact_triggers:
            lowered = trigger.lower()
            normalized = lowered.replace(" ", "_").replace("-", "_")
            if lowered in query_lower or lowered in query_tokens or normalized in feature_labels:
                score += 8.0
                reasons.append(f"Matched artifact trigger '{trigger}'")

        for example in profile.example_prompts:
            if example.strip().lower() == query_lower:
                score += 8.0
                reasons.append("Matched a published example prompt")

        for trigger in profile.anti_triggers:
            lowered = trigger.lower()
            if lowered in query_lower:
                score -= 8.0
                reasons.append(f"Applied anti-trigger '{trigger}'")

        if score > 0.25 and reasons:
            raw.append((score, reasons, profile))

    raw.sort(key=lambda item: (-item[0], item[2].id))
    candidates: list[RoutingCandidate] = []
    for score, reasons, profile in raw:
        confidence = max(0.0, min(0.98, 1.0 - math.exp(-score / 7.0)))
        candidates.append(RoutingCandidate(profile=profile, confidence=confidence, score=score, reasons=tuple(reasons)))
    return candidates


def _alternative_choices(tasks: list[str], profiles: list[SpecialistProfile]) -> list[RoutingCandidate]:
    """Offer all distinct, decisive owners in request order or ask an open question."""
    if len(tasks) > 3:
        return []
    choices: dict[str, RoutingCandidate] = {}
    for position, task in enumerate(tasks, start=1):
        ranked = _candidate_scores(task, profiles, extract_routing_features(task))
        if not ranked or ranked[0].confidence < MIN_ROUTE_CONFIDENCE:
            return []
        if len(ranked) > 1 and ranked[0].confidence - ranked[1].confidence < MIN_LEAD_GAP:
            return []
        # A score describes this option only. A reason for the full request
        # would incorrectly promise a match to every alternative.
        owner = replace(ranked[0], reasons=(f"Matched task {position} of {len(tasks)} possible tasks.",))
        choices.setdefault(owner.profile.id, owner)
    return list(choices.values()) if len(choices) == len(tasks) else []


def _clarification(
    query: str,
    candidates: list[RoutingCandidate],
    reason: str,
    guidance: dict[str, str],
    *,
    question: str | None = None,
) -> RoutingDecision:
    shortlist = candidates[:3]
    eligible = [
        candidate
        for candidate in shortlist
        if candidate.profile.id in guidance or candidate.confidence >= MIN_ROUTE_CONFIDENCE
    ]
    options = [
        {
            "specialist_id": candidate.profile.id,
            "display_name": candidate.profile.display_name,
            "label": candidate.profile.display_name,
            "one_line_purpose": candidate.profile.one_line_purpose,
            "you_provide": {tier: list(items) for tier, items in candidate.profile.you_provide.items()},
            "approval_in_words": f"Use {candidate.profile.display_name}",
            **({"suggested_input": guidance[candidate.profile.id]} if candidate.profile.id in guidance else {}),
            "tools": list(candidate.profile.tools),
            "purpose": candidate.profile.purpose or candidate.profile.description,
            "required_permissions": list(candidate.profile.required_permissions),
            "interactive_authorization_required": candidate.profile.interactive_authorization_required,
        }
        for candidate in eligible
    ]
    clarification_question = question or (
        eligible[0].profile.clarifying_question
        if len(options) == 1
        else (
            "What outcome should this evidence help you reach?"
            if guidance
            else "What outcome do you want, and what kind of evidence do you have?"
        )
    )
    return RoutingDecision(
        query=query,
        primary_profile=None,
        confidence=shortlist[0].confidence if shortlist else 0.0,
        match_reasons=(reason,),
        criticality="unknown",
        interactive_authorization_required=False,
        recommended_skills=(),
        status="clarification_required",
        ranked_candidates=tuple(shortlist),
        clarification={
            "reason": reason,
            "question": clarification_question,
            "free_word_reply": "Reply with an option, specialist ID, or describe your goal in your own words.",
            "supported_input_kinds": list(INPUT_KINDS),
            "options": options,
        },
        next_steps={
            "interpretation": "The request needs one material detail before a specialist can be selected.",
            "first_step": (
                "Choose one offered option or answer in your own words."
                if options
                else "Answer the question in your own words."
            ),
            "you_provide": {
                "to_discuss": ["Your intended outcome and known constraints"],
                "to_analyze": ["The kind of redacted local evidence available"],
                "to_execute": ["A local artifact path and permission to read it"],
            },
        },
    )


def _paused(query: str, reason: str) -> RoutingDecision:
    """Retain the non-routing wire status without soliciting a new action."""
    result = _clarification(query, [], reason, {}, question="The review is on hold.")
    return replace(
        result,
        clarification={**(result.clarification or {}), "free_word_reply": "No reply is needed."},
        next_steps={
            "interpretation": reason,
            "first_step": "No reply is needed.",
            "you_provide": {"to_discuss": [], "to_analyze": [], "to_execute": []},
        },
    )


def _routed(
    query: str,
    candidate: RoutingCandidate,
    candidates: list[RoutingCandidate],
    registry_path: Path | None,
    force_critical: bool,
    *,
    selection: bool = False,
) -> RoutingDecision:
    profile = candidate.profile
    is_critical = profile.is_critical or force_critical
    triad_plan = assemble_triad_plan(profile, query, registry_path) if is_critical else None
    return RoutingDecision(
        query=query,
        primary_profile=profile,
        confidence=candidate.confidence,
        match_reasons=candidate.reasons,
        criticality="critical" if is_critical else "normal",
        interactive_authorization_required=profile.interactive_authorization_required,
        recommended_skills=profile.skills,
        triad_plan=triad_plan,
        status="routed",
        ranked_candidates=tuple(candidates[:5]),
        next_steps={
            "interpretation": (
                f"You selected {profile.display_name} for your original request."
                if selection
                else f"{profile.display_name} is the suggested specialist for this request."
            ),
            "first_step": profile.first_step,
            "you_provide": {tier: list(items) for tier, items in profile.you_provide.items()},
        },
    )


def select_specialist(
    query: str,
    specialist_id: str,
    *,
    registry_path: Path | None = None,
    force_critical: bool = False,
) -> RoutingDecision:
    """Bind an explicit registry choice to the original request without scoring."""
    profile = get_specialist(specialist_id, registry_path)
    candidate = RoutingCandidate(profile, 0.0, 0.0, ("Operator selected this registered specialist.",))
    return _routed(query, candidate, [], registry_path, force_critical, selection=True)


def route_request(
    query: str,
    *,
    registry_path: Path | None = None,
    force_critical: bool = False,
    input_kinds: tuple[str, ...] = (),
    optional_classifier: OptionalClassifier | None = None,
    classifier_model: str | None = None,
    classifier_deadline_ms: int | None = None,
    classifier_token_budget: int | None = None,
) -> RoutingDecision:
    """Route a request or return a reviewable clarification requirement."""
    profiles = load_specialists_registry(registry_path)
    clean_query = query.strip()
    query_lower = clean_query.lower()
    features = extract_routing_features(clean_query)
    inferred_kinds, evidence_only, withdrawn = describe_evidence(clean_query)
    guidance = input_guidance(input_kinds or inferred_kinds)
    guidance = {profile.id: guidance[profile.id] for profile in profiles if profile.id in guidance}

    for profile in profiles:
        clean_id = profile.id.lower()
        short_id = clean_id.removeprefix("cops-")
        direct_reference = (
            clean_id in _tokens(query_lower)
            or query_lower == short_id
            or re.search(rf"(?<![a-z0-9-])@{re.escape(short_id)}(?![a-z0-9-])", query_lower) is not None
        )
        if direct_reference:
            candidate = RoutingCandidate(
                profile=profile,
                confidence=0.99,
                score=99.0,
                reasons=(f"Direct profile match for '{profile.id}' in request",),
            )
            return _routed(clean_query, candidate, [candidate], registry_path, force_critical)

    # A stop is terminal unless there are other declared or still-active
    # evidence choices. Preserve intentional specialist selection above.
    if not input_kinds and not (withdrawn and guidance):
        if withdrawn:
            return _paused(clean_query, "The evidence review was withdrawn.")
        if stand_down(clean_query):
            return _paused(clean_query, "The requested action was declined.")

    outcomes = requested_outcomes(clean_query).intersection(
        profile.id for profile in profiles if any(_is_request(profile, t) for t in profile.symptom_triggers)
    )
    candidates = _candidate_scores(clean_query, profiles, features, outcomes)
    top = candidates[0] if candidates else None
    # Topic keywords alone can exceed the score threshold even after cancellation.
    # Do not offer an inferred specialist or send such text to an optional classifier.
    pause = "The evidence review was withdrawn." if withdrawn else None
    if not pause and top and top.profile.id == "cops-incident-responder":
        pause = incident_pause(clean_query)
    pause = pause or withheld_task(clean_query)
    runner = candidates[1] if len(candidates) > 1 else None
    question = None
    if pause:
        if not input_kinds and not (withdrawn and guidance):
            return _clarification(clean_query, [], pause, {}, question="Is there another outcome you want help with?")
        # Keep declared evidence options below, without reintroducing a high-scoring
        # inferred assignment or passing the paused request to a classifier.
        candidates = []
        top = None
        deterministic_reason = (
            "A review was withdrawn. Confirm which evidence to use before continuing."
            if withdrawn and guidance
            else pause
        )
    elif (choice := unsettled_question(clean_query)) or missing_target(clean_query):
        # Even a perfect topic match cannot pick a missing version or scope.
        # Preserve input guidance, but do not have a provider make that choice.
        deterministic_reason = "The request leaves the input or scope undecided."
        question = choice or "Which input or scope should the review use?"
        if not guidance and not input_kinds:
            return _clarification(clean_query, [], deterministic_reason, {}, question=question)
        candidates = []
        top = None
    elif competing_tasks(clean_query):
        deterministic_reason = "The request leaves competing tasks to prioritize."
        question = "Which task should the review prioritize?"
        if not guidance and not input_kinds:
            return _clarification(clean_query, [], deterministic_reason, {}, question=question)
        candidates = []
        top = None
    elif tasks := alternative_tasks(clean_query):
        # A high topic score cannot choose between two explicit actions. Preserve
        # evidence-based options below, without asking a provider to decide.
        deterministic_reason = "The request offers a choice between tasks."
        question = "Which task should the review prioritize?"
        if not guidance and not input_kinds:
            choices = _alternative_choices(tasks, profiles)
            return _clarification(clean_query, choices, deterministic_reason, {}, question=question)
        top = None
    elif len(outcomes) > 1:
        deterministic_reason = "The request describes multiple specialist outcomes."
        question = "Which outcome should the review prioritize?"
        if not guidance and not input_kinds:
            options = [c for c in candidates if c.profile.id in outcomes]
            return _clarification(clean_query, options, deterministic_reason, {}, question=question)
        top = None
    elif evidence_only and guidance:
        deterministic_reason = "The request describes evidence but leaves the desired outcome open."
    elif top is None or top.confidence < MIN_ROUTE_CONFIDENCE:
        deterministic_reason = "No specialist reached the minimum routing confidence of 0.65"
    elif runner is not None and top.confidence - runner.confidence < MIN_LEAD_GAP:
        deterministic_reason = "The leading specialists are within the minimum confidence gap of 0.15"
    elif not input_kinds or set(guidance) == {top.profile.id}:
        return _routed(clean_query, top, candidates, registry_path, force_critical)
    else:
        deterministic_reason = "The stated goal and declared evidence do not identify the same single specialist."
        question = "Which outcome should the review prioritize?"

    if input_kinds or guidance:
        matching = [candidate for candidate in candidates if candidate.profile.id in guidance]
        matched_ids = {candidate.profile.id for candidate in matching}
        matching.extend(
            RoutingCandidate(profile, 0.0, 0.0, ("This specialist can use the indicated evidence.",))
            for profile in profiles
            if profile.id in guidance and profile.id not in matched_ids
        )
        if input_kinds and not evidence_only and top is not None and top.confidence >= MIN_ROUTE_CONFIDENCE:
            if top.profile.id not in guidance:
                matching.insert(0, top)
        return _clarification(clean_query, matching or candidates, deterministic_reason, guidance, question=question)

    if optional_classifier is None:
        return _clarification(clean_query, candidates, deterministic_reason, guidance)
    if not classifier_model or classifier_deadline_ms is None or classifier_token_budget is None:
        return _clarification(
            clean_query, candidates, "Optional classifier requires explicit model, deadline, and budget", guidance
        )
    if (
        type(classifier_deadline_ms) is not int
        or type(classifier_token_budget) is not int
        or classifier_deadline_ms <= 0
        or classifier_token_budget <= 0
    ):
        return _clarification(clean_query, candidates, "Optional classifier deadline or budget is exhausted", guidance)

    request = ClassifierRequest(
        model=classifier_model,
        deadline_ms=classifier_deadline_ms,
        token_budget=classifier_token_budget,
        features=features.redacted_dict(),
        registered_specialist_ids=tuple(profile.id for profile in profiles),
    )
    try:
        response = _bounded_classification(optional_classifier, request)
    except TimeoutError, ValueError:
        return _clarification(clean_query, candidates, "Optional classifier was unavailable or timed out", guidance)
    selected = next((profile for profile in profiles if profile.id == response.specialist_id), None)
    if type(response.tokens_used) is not int or not 0 <= response.tokens_used <= classifier_token_budget:
        return _clarification(clean_query, candidates, "Optional classifier exceeded its token budget", guidance)
    if (
        selected is None
        or type(response.confidence) not in (int, float)
        or not math.isfinite(response.confidence)
        or not MIN_ROUTE_CONFIDENCE <= response.confidence <= 1.0
    ):
        return _clarification(
            clean_query, candidates, "Optional classifier returned an invalid or low-confidence route", guidance
        )

    classified = RoutingCandidate(
        profile=selected,
        confidence=response.confidence,
        score=response.confidence,
        reasons=("Configured optional classifier selected a registered specialist from redacted features",),
    )
    remaining = [candidate for candidate in candidates if candidate.profile.id != selected.id]
    return _routed(clean_query, classified, [classified, *remaining], registry_path, force_critical)
