"""Deterministic, local-only SOC case report records and presentations."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from .casework import SIGNIN_ALTERNATIVES, SIGNIN_CLAIM_ID

INPUT_SCHEMA = "cops.soc-report-input/v1"
REPORT_SCHEMA = "cops.soc-case-report/v1"
EXPORT_SCHEMA = "cops.soc-case-report-export/v1"
TEMPLATE_VERSIONS = {
    "investigation-brief": 1,
    "technical-assessment": 2,
    "follow-up-retest": 1,
    "shift-case-update": 1,
}

_ID = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_CLAIM_STATUSES = {"observation", "assessment", "unknown", "contested"}
_COVERAGE_STATUSES = {"complete", "partial", "unavailable", "error", "stale"}
_CONFIDENCE = {"low", "moderate", "high", "unknown"}
_SENSITIVE_KEY = re.compile(
    r"(?:authorization|cookie|credential|password|passwd|private_key|secret|"
    r"api_key|access_token|refresh_token|raw_record|request_text|email|"
    r"user_principal_name|ip_address)",
    re.IGNORECASE,
)
_SECRET_VALUE = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|authorization|cookie|token)\s*[:=]\s*(?:(?:bearer|basic)\s+)?([^\s,;]+)"
)


class ReportError(ValueError):
    """A bounded report contract error that never includes supplied values."""


def _fail(path: str, problem: str) -> None:
    raise ReportError(f"{path}: {problem}")


def _keys(
    value: Mapping[str, Any],
    path: str,
    required: set[str],
    optional: set[str] | None = None,
) -> None:
    optional = optional or set()
    missing = required - set(value)
    unknown = set(value) - required - optional
    if missing:
        _fail(path, "missing required fields: " + ", ".join(sorted(missing)))
    if unknown:
        _fail(path, "unknown fields: " + ", ".join(sorted(unknown)))


def _text(value: Any, path: str, *, maximum: int = 2000) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        _fail(path, f"must be non-empty text of at most {maximum} characters")
    return value.strip()


def _identifier(value: Any, path: str) -> str:
    text = _text(value, path, maximum=64)
    if not _ID.fullmatch(text):
        _fail(path, "must be a lowercase opaque alias")
    return text


def _digest(value: Any, path: str) -> str:
    text = _text(value, path, maximum=64)
    if not _DIGEST.fullmatch(text):
        _fail(path, "must be a lowercase SHA-256 digest")
    return text


def _timestamp(value: Any, path: str) -> str:
    text = _text(value, path, maximum=20)
    if not _TIME.fullmatch(text):
        _fail(path, "must be UTC time in YYYY-MM-DDTHH:MM:SSZ format")
    try:
        datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        _fail(path, "must be a valid UTC timestamp")
    return text


def _integer(value: Any, path: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        _fail(path, f"must be an integer of at least {minimum}")
    return value


def _list(value: Any, path: str, *, maximum: int = 1000) -> list[Any]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        _fail(path, "must be a list")
    result = list(value)
    if len(result) > maximum:
        _fail(path, f"must contain at most {maximum} entries")
    return result


def _sanitize(value: Any, path: str, redacted: list[str]) -> Any:
    if isinstance(value, Mapping):
        clean: dict[str, Any] = {}
        for key, child in value.items():
            if not isinstance(key, str):
                _fail(path, "mapping keys must be text")
            child_path = f"{path}.{key}"
            if _SENSITIVE_KEY.search(key):
                redacted.append(child_path)
                continue
            clean[key] = _sanitize(child, child_path, redacted)
        return clean
    if isinstance(value, list):
        return [_sanitize(child, f"{path}[{index}]", redacted) for index, child in enumerate(value)]
    if isinstance(value, tuple):
        return [_sanitize(child, f"{path}[{index}]", redacted) for index, child in enumerate(value)]
    if isinstance(value, str):
        changed = False

        def replace(match: re.Match[str]) -> str:
            nonlocal changed
            changed = True
            return f"{match.group(1)}=[REDACTED]"

        clean = _SECRET_VALUE.sub(replace, value)
        clean = re.sub(r"(?i)\b(?:bearer|basic)\s+[a-z0-9._~+/=-]+", "[REDACTED]", clean)
        clean = re.sub(r"[^\s@]+@[^\s@]+", "[REDACTED]", clean)
        if changed or clean != value:
            redacted.append(path)
        return clean
    return value


def _canonical_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise ReportError("report input must be finite canonical JSON data") from exc


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _normalize_snapshot(snapshot: Mapping[str, object]) -> tuple[dict[str, Any], list[str]]:
    if not isinstance(snapshot, Mapping):
        _fail("snapshot", "must be a mapping")
    redacted: list[str] = []
    clean = _sanitize(snapshot, "snapshot", redacted)
    _keys(
        clean,
        "snapshot",
        {"schema_version", "case_id", "revision", "case_digest", "scope", "evidence", "claims", "limitations"},
    )
    if clean["schema_version"] != INPUT_SCHEMA:
        _fail("snapshot.schema_version", f"must be {INPUT_SCHEMA}")

    scope = clean["scope"]
    if not isinstance(scope, Mapping):
        _fail("snapshot.scope", "must be a mapping")
    _keys(scope, "snapshot.scope", {"tenant_alias", "account_alias", "start", "end"})
    normalized_scope = {
        "tenant_alias": _identifier(scope["tenant_alias"], "snapshot.scope.tenant_alias"),
        "account_alias": _identifier(scope["account_alias"], "snapshot.scope.account_alias"),
        "start": _timestamp(scope["start"], "snapshot.scope.start"),
        "end": _timestamp(scope["end"], "snapshot.scope.end"),
    }
    if normalized_scope["start"] >= normalized_scope["end"]:
        _fail("snapshot.scope", "start must precede end")

    evidence = clean["evidence"]
    if not isinstance(evidence, Mapping):
        _fail("snapshot.evidence", "must be a mapping")
    _keys(evidence, "snapshot.evidence", {"source_counts", "source_coverage", "observation_refs"})
    source_counts = evidence["source_counts"]
    if not isinstance(source_counts, Mapping):
        _fail("snapshot.evidence.source_counts", "must be a mapping")
    counts: dict[str, int] = {}
    for source, count in source_counts.items():
        source_id = _identifier(source, "snapshot.evidence.source_counts source")
        counts[source_id] = _integer(count, f"snapshot.evidence.source_counts.{source_id}")

    refs = sorted(
        {
            _digest(ref, f"snapshot.evidence.observation_refs[{index}]")
            for index, ref in enumerate(_list(evidence["observation_refs"], "snapshot.evidence.observation_refs"))
        }
    )
    coverage: list[dict[str, Any]] = []
    seen_sources: set[str] = set()
    for index, entry in enumerate(_list(evidence["source_coverage"], "snapshot.evidence.source_coverage")):
        path = f"snapshot.evidence.source_coverage[{index}]"
        if not isinstance(entry, Mapping):
            _fail(path, "must be a mapping")
        _keys(entry, path, {"source_id", "status", "start", "end", "result_count"})
        source_id = _identifier(entry["source_id"], f"{path}.source_id")
        if source_id in seen_sources:
            _fail(path, "duplicates a source")
        seen_sources.add(source_id)
        status = _text(entry["status"], f"{path}.status", maximum=16)
        if status not in _COVERAGE_STATUSES:
            _fail(f"{path}.status", "is not supported")
        start = _timestamp(entry["start"], f"{path}.start")
        end = _timestamp(entry["end"], f"{path}.end")
        if start >= end or start < normalized_scope["start"] or end > normalized_scope["end"]:
            _fail(path, "time window must be non-empty and inside case scope")
        result_count = _integer(entry["result_count"], f"{path}.result_count")
        if source_id not in counts or counts[source_id] != result_count:
            _fail(path, "result count must match source_counts")
        coverage.append(
            {"source_id": source_id, "status": status, "start": start, "end": end, "result_count": result_count}
        )
    if set(counts) != seen_sources:
        _fail("snapshot.evidence", "source_counts and source_coverage must name the same sources")
    coverage.sort(key=lambda item: item["source_id"])

    claims: list[dict[str, Any]] = []
    claim_ids: set[str] = set()
    ref_set = set(refs)
    for index, entry in enumerate(_list(clean["claims"], "snapshot.claims")):
        path = f"snapshot.claims[{index}]"
        if not isinstance(entry, Mapping):
            _fail(path, "must be a mapping")
        _keys(entry, path, {"claim_id", "summary", "status", "confidence", "supporting_refs"}, {"conflicting_refs"})
        claim_id = _identifier(entry["claim_id"], f"{path}.claim_id")
        if claim_id in claim_ids:
            _fail(path, "duplicates a claim ID")
        claim_ids.add(claim_id)
        status = _text(entry["status"], f"{path}.status", maximum=16)
        if status not in _CLAIM_STATUSES:
            _fail(f"{path}.status", "is not supported")
        confidence = _text(entry["confidence"], f"{path}.confidence", maximum=16)
        if confidence not in _CONFIDENCE:
            _fail(f"{path}.confidence", "is not supported")
        supporting = sorted(
            {
                _digest(ref, f"{path}.supporting_refs")
                for ref in _list(entry["supporting_refs"], f"{path}.supporting_refs")
            }
        )
        conflicting = sorted(
            {
                _digest(ref, f"{path}.conflicting_refs")
                for ref in _list(entry.get("conflicting_refs", []), f"{path}.conflicting_refs")
            }
        )
        if set(supporting) & set(conflicting):
            _fail(path, "evidence cannot both support and contradict the same claim")
        if not set(supporting + conflicting) <= ref_set:
            _fail(path, "references an observation outside the evidence snapshot")
        if status in {"observation", "assessment", "contested"} and not supporting:
            _fail(path, "factual claims require supporting evidence references")
        if status == "contested" and not conflicting:
            _fail(path, "contested claims require conflicting evidence references")
        if status == "unknown" and (supporting or conflicting):
            _fail(path, "unknown claims cannot assert evidence references")
        if status != "contested" and conflicting:
            _fail(path, "conflicting evidence references require contested status")
        claims.append(
            {
                "claim_id": claim_id,
                "summary": _text(entry["summary"], f"{path}.summary"),
                "status": status,
                "confidence": confidence,
                "supporting_refs": supporting,
                "conflicting_refs": conflicting,
            }
        )
    claims.sort(key=lambda item: item["claim_id"])

    limitations = sorted(
        {
            _text(item, "snapshot.limitations entry")
            for item in _list(clean["limitations"], "snapshot.limitations", maximum=100)
        }
    )
    return (
        {
            "case_id": _identifier(clean["case_id"], "snapshot.case_id"),
            "revision": _integer(clean["revision"], "snapshot.revision"),
            "case_digest": _digest(clean["case_digest"], "snapshot.case_digest"),
            "scope": normalized_scope,
            "evidence": {
                "source_counts": dict(sorted(counts.items())),
                "source_coverage": coverage,
                "observation_refs": refs,
            },
            "claims": claims,
            "limitations": limitations,
        },
        sorted(set(redacted)),
    )


def _string_list(value: Sequence[str], path: str, redacted: list[str]) -> list[str]:
    clean = _sanitize(list(value), path, redacted)
    return sorted({_text(item, f"{path} entry") for item in _list(clean, path, maximum=100)})


def _changes(previous: Mapping[str, Any], current: Mapping[str, Any]) -> list[str]:
    comparisons = (
        ("case revision", previous["case"]["revision"], current["case"]["revision"]),
        ("case digest", previous["case"]["digest"], current["case"]["digest"]),
        ("evidence snapshot", previous["evidence_snapshot"], current["evidence_snapshot"]),
        ("scope", previous["scope"], current["scope"]),
        ("disposition", previous["disposition"], current["disposition"]),
        ("confidence", previous["confidence"], current["confidence"]),
        ("claims", previous["claims"], current["claims"]),
        ("limitations", previous["limitations"], current["limitations"]),
        ("open questions", previous["open_questions"], current["open_questions"]),
        ("recommendations", previous["recommendations"], current["recommendations"]),
        ("next action", previous["next"], current["next"]),
    )
    return [label for label, before, after in comparisons if before != after]


def build_report(
    snapshot: Mapping[str, object],
    *,
    question: str,
    disposition: str,
    confidence: str,
    confidence_basis: str,
    next_action: str,
    template_id: str = "investigation-brief",
    previous_report: Mapping[str, object] | None = None,
    open_questions: Sequence[str] = (),
    recommendations: Sequence[str] = (),
    next_owner: str | None = None,
) -> dict[str, object]:
    """Build or revise one validated, deterministic report record."""

    normalized, redacted = _normalize_snapshot(snapshot)
    if template_id not in TEMPLATE_VERSIONS:
        _fail("template_id", "is not supported")
    text_redactions: list[str] = []
    text_input = _sanitize(
        {
            "question": question,
            "disposition": disposition,
            "confidence_basis": confidence_basis,
            "next_action": next_action,
            "next_owner": next_owner,
        },
        "report",
        text_redactions,
    )
    confidence_value = _text(confidence, "confidence", maximum=16)
    if confidence_value not in _CONFIDENCE:
        _fail("confidence", "is not supported")
    owner = None if text_input["next_owner"] is None else _identifier(text_input["next_owner"], "next_owner")
    report_id = (
        "report-"
        + hashlib.sha256(
            (normalized["case_id"] + "\0" + _text(text_input["question"], "question").casefold()).encode("utf-8")
        ).hexdigest()[:24]
    )
    evidence_snapshot = {
        "digest": _hash(normalized["evidence"]),
        "time_window": {"start": normalized["scope"]["start"], "end": normalized["scope"]["end"]},
        **normalized["evidence"],
    }
    record: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA,
        "report_id": report_id,
        "revision": 1,
        "template": {"id": template_id, "version": TEMPLATE_VERSIONS[template_id]},
        "case": {"id": normalized["case_id"], "revision": normalized["revision"], "digest": normalized["case_digest"]},
        "question": _text(text_input["question"], "question"),
        "disposition": _text(text_input["disposition"], "disposition"),
        "confidence": {"level": confidence_value, "basis": _text(text_input["confidence_basis"], "confidence_basis")},
        "scope": normalized["scope"],
        "evidence_snapshot": evidence_snapshot,
        "claims": normalized["claims"],
        "limitations": normalized["limitations"],
        "open_questions": _string_list(open_questions, "open_questions", text_redactions),
        "recommendations": _string_list(recommendations, "recommendations", text_redactions),
        "next": {"owner": owner, "action": _text(text_input["next_action"], "next_action")},
        "changes": {"baseline_revision": None, "summary": ["initial report"]},
        "redaction": {
            "policy": "cops-soc-report-redaction/v1",
            "state": "applied" if redacted or text_redactions else "verified",
            "paths": sorted(set(redacted + text_redactions)),
        },
    }
    if previous_report is not None:
        previous = validate_report(previous_report)
        if previous.get("schema_version") != REPORT_SCHEMA or previous.get("report_id") != report_id:
            _fail("previous_report", "must be an earlier revision of the same report")
        previous_revision = _integer(previous.get("revision"), "previous_report.revision", minimum=1)
        if (
            previous["case"]["revision"] > normalized["revision"]
            or previous["case"]["revision"] == normalized["revision"]
            and any(previous[key] != record[key] for key in ("case", "scope", "evidence_snapshot"))
        ):
            _fail("previous_report", "case revision or evidence snapshot does not match")
        changes = _changes(previous, record)
        if not changes:
            return previous
        before = set(previous["evidence_snapshot"]["observation_refs"])
        current = set(evidence_snapshot["observation_refs"])
        record["evidence_usage"] = {"added": sorted(current - before), "reused": sorted(current & before)}
        record["revision"] = previous_revision + 1
        record["changes"] = {"baseline_revision": previous_revision, "summary": changes}
    _canonical_bytes(record)
    return record


def validate_report(report: Mapping[str, object]) -> dict[str, Any]:
    """Rebuild the record before rendering stored or externally supplied JSON."""
    try:
        value = copy.deepcopy(dict(report))
        case = value["case"]
        evidence = value["evidence_snapshot"]
        snapshot = {
            "schema_version": INPUT_SCHEMA,
            "case_id": case["id"],
            "revision": case["revision"],
            "case_digest": case["digest"],
            "scope": value["scope"],
            "evidence": {key: evidence[key] for key in ("source_counts", "source_coverage", "observation_refs")},
            "claims": value["claims"],
            "limitations": value["limitations"],
        }
        expected = build_report(
            snapshot,
            question=value["question"],
            disposition=value["disposition"],
            confidence=value["confidence"]["level"],
            confidence_basis=value["confidence"]["basis"],
            next_action=value["next"]["action"],
            next_owner=value["next"]["owner"],
            template_id=value["template"]["id"],
            open_questions=value["open_questions"],
            recommendations=value["recommendations"],
        )
        # Preserve the original presentation for archived technical records.
        # Canonical comparison below still enforces exact types and fields.
        if value["template"] == {"id": "technical-assessment", "version": 1}:
            expected["template"] = {"id": "technical-assessment", "version": 1}
        revision = _integer(value["revision"], "revision", minimum=1)
        if revision > 1:
            changes = value["changes"]
            _keys(changes, "changes", {"baseline_revision", "summary"})
            allowed = {
                "case revision",
                "case digest",
                "evidence snapshot",
                "scope",
                "disposition",
                "confidence",
                "claims",
                "limitations",
                "open questions",
                "recommendations",
                "next action",
            }
            if (
                _integer(changes["baseline_revision"], "baseline_revision", minimum=1) != revision - 1
                or not _list(changes["summary"], "changes.summary")
                or not set(changes["summary"]) <= allowed
            ):
                _fail("changes", "invalid baseline or summary")
            expected.update(revision=revision, changes=changes)
            # Earlier v1 records carry only the baseline and change summary.
            if "evidence_usage" in value:
                usage = value["evidence_usage"]
                _keys(usage, "evidence_usage", {"added", "reused"})
                added = _list(usage["added"], "evidence_usage.added")
                reused = _list(usage["reused"], "evidence_usage.reused")
                if (
                    sorted(added + reused) != expected["evidence_snapshot"]["observation_refs"]
                    or added != sorted(added)
                    or reused != sorted(reused)
                ):
                    _fail("evidence_usage", "must partition this snapshot's observation references")
                expected["evidence_usage"] = usage
        redaction = value["redaction"]
        paths = _list(redaction["paths"], "redaction.paths")
        if not all(re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.\[\]-]{0,255}", path) for path in paths):
            _fail("redaction", "invalid field path")
        expected["redaction"] = {
            "policy": "cops-soc-report-redaction/v1",
            "state": "applied" if paths else "verified",
            "paths": sorted(set(paths)),
        }
        if _canonical_bytes(expected) != _canonical_bytes(value):
            _fail("report", "record is incomplete, inconsistent or unredacted")
        return value
    except (KeyError, TypeError, AttributeError, IndexError) as exc:
        raise ReportError("report: invalid or missing fields") from exc


def present_report(report: Mapping[str, object], template_id: str | None) -> dict[str, Any]:
    """Select a template on a validated copy without revising the underlying assessment."""
    copy_report = validate_report(report)
    if copy_report.get("schema_version") != REPORT_SCHEMA:
        _fail("report.schema_version", f"must be {REPORT_SCHEMA}")
    if template_id is None:
        return copy_report
    if template_id not in TEMPLATE_VERSIONS:
        _fail("template_id", "is not supported")
    copy_report["template"] = {"id": template_id, "version": TEMPLATE_VERSIONS[template_id]}
    _canonical_bytes(copy_report)
    return copy_report


def render_json(report: Mapping[str, object], *, template_id: str | None = None) -> str:
    """Render a canonical JSON presentation with one trailing newline."""

    presented = present_report(report, template_id)
    envelope = {
        "schema_version": EXPORT_SCHEMA,
        "format": "json",
        "template": presented["template"],
        "report": presented,
    }
    return _canonical_bytes(envelope).decode("ascii") + "\n"


def _bullet(items: Sequence[str], empty: str = "None recorded.") -> list[str]:
    return [f"- {item}" for item in items] or [f"- {empty}"]


def _claim_lines(report: Mapping[str, Any]) -> list[str]:
    lines: list[str] = []
    for claim in report["claims"]:
        refs = ", ".join(claim["supporting_refs"]) or "none"
        conflict = ", ".join(claim["conflicting_refs"])
        suffix = f"; conflicts: {conflict}" if conflict else ""
        lines.append(
            f"- `{claim['claim_id']}` [{claim['status']}; {claim['confidence']}]: "
            f"{claim['summary']} (supports: {refs}{suffix})"
        )
    return lines or ["- No claims recorded."]


def _coverage_lines(report: Mapping[str, Any]) -> list[str]:
    return [
        f"- `{item['source_id']}`: {item['status']}, {item['result_count']} result(s), {item['start']} to {item['end']}"
        for item in report["evidence_snapshot"]["source_coverage"]
    ] or ["- No source coverage recorded."]


def _header(report: Mapping[str, Any]) -> list[str]:
    template = report["template"]
    return [
        "# SOC case report",
        "",
        f"Report: `{report['report_id']}` revision {report['revision']}",
        f"Template: `{template['id']}` version {template['version']}",
        f"Case: `{report['case']['id']}` revision {report['case']['revision']}",
        f"Evidence snapshot: `{report['evidence_snapshot']['digest']}`",
        "",
    ]


def _brief(report: Mapping[str, Any]) -> list[str]:
    return [
        "## Question and answer",
        "",
        report["question"],
        "",
        f"Disposition: {report['disposition']}",
        "",
        "## Confidence",
        "",
        f"{report['confidence']['level']}: {report['confidence']['basis']}",
        "",
        "## Evidence-linked findings",
        "",
        *_claim_lines(report),
        "",
        "## Scope and coverage",
        "",
        f"{report['scope']['start']} to {report['scope']['end']}",
        "",
        *_coverage_lines(report),
        "",
        "## Limitations and unresolved questions",
        "",
        *_bullet(report["limitations"] + report["open_questions"]),
        "",
        "## Next action",
        "",
        f"Owner: {report['next']['owner'] or 'unassigned'}",
        "",
        report["next"]["action"],
    ]


def _technical(report: Mapping[str, Any]) -> list[str]:
    """Keep hypotheses distinct from findings, including on older report revisions."""
    discussion = []
    if report["template"]["version"] == 2:
        if any(claim["claim_id"] == SIGNIN_CLAIM_ID for claim in report["claims"]):
            discussion.extend(["### Hypotheses considered", "", *_bullet(SIGNIN_ALTERNATIVES), ""])
        discussion.extend(["## Open questions", "", *_bullet(report["open_questions"]), ""])
    return [
        "## Assessment question",
        "",
        report["question"],
        "",
        "## Scope and method",
        "",
        f"Case-scoped observations from {report['scope']['start']} to {report['scope']['end']}; no live provider query was performed by this formatter.",
        "",
        "## Source coverage",
        "",
        *_coverage_lines(report),
        "",
        "## Findings and competing explanations",
        "",
        *_claim_lines(report),
        "",
        f"Disposition: {report['disposition']}",
        "",
        *discussion,
        "## Limitations",
        "",
        *_bullet(report["limitations"]),
        "",
        "## Recommendations",
        "",
        *_bullet(report["recommendations"]),
    ]


def _follow_up(report: Mapping[str, Any]) -> list[str]:
    baseline = report["changes"]["baseline_revision"]
    usage = report.get("evidence_usage")
    references = (
        []
        if usage is None
        else [
            f"Added: {', '.join(usage['added']) or 'none'}",
            "",
            f"Reused: {', '.join(usage['reused']) or 'none'}",
            "",
        ]
    )
    return [
        "## Retest question",
        "",
        report["question"],
        "",
        "## Baseline and changes",
        "",
        f"Baseline revision: {baseline if baseline is not None else 'none (initial report)'}",
        "",
        *_bullet(report["changes"]["summary"]),
        "",
        "## Current outcome and confidence",
        "",
        f"{report['disposition']} ({report['confidence']['level']}): {report['confidence']['basis']}",
        "",
        "## Evidence reused or added",
        "",
        *references,
        *_claim_lines(report),
        "",
        "## Gaps and next action",
        "",
        *_bullet(report["limitations"] + report["open_questions"]),
        "",
        report["next"]["action"],
    ]


def _shift(report: Mapping[str, Any]) -> list[str]:
    return [
        "## Disposition",
        "",
        report["disposition"],
        "",
        "## Changes",
        "",
        *_bullet(report["changes"]["summary"]),
        "",
        "## Open questions",
        "",
        *_bullet(report["open_questions"]),
        "",
        "## Next owner and action",
        "",
        f"Owner: {report['next']['owner'] or 'unassigned'}",
        "",
        report["next"]["action"],
        "",
        "## Case and evidence links",
        "",
        f"- Case `{report['case']['id']}` revision {report['case']['revision']}",
        f"- Evidence snapshot `{report['evidence_snapshot']['digest']}`",
        *_claim_lines(report),
    ]


_MARKDOWN = {
    "investigation-brief": _brief,
    "technical-assessment": _technical,
    "follow-up-retest": _follow_up,
    "shift-case-update": _shift,
}


def render_markdown(report: Mapping[str, object], *, template_id: str | None = None) -> str:
    """Render deterministic Markdown using a versioned presentation template."""

    presented = present_report(report, template_id)
    lines = _header(presented) + _MARKDOWN[presented["template"]["id"]](presented)
    return "\n".join(lines).rstrip() + "\n"


def render_report(report: Mapping[str, object], *, format: str = "markdown", template_id: str | None = None) -> str:
    """Render one report without I/O or provider access."""

    if format == "markdown":
        return render_markdown(report, template_id=template_id)
    if format == "json":
        return render_json(report, template_id=template_id)
    _fail("format", "must be markdown or json")
    raise AssertionError("unreachable")
