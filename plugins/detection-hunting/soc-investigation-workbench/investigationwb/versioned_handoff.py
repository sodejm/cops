"""Validated, versioned, redacted SOC lifecycle handoffs."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any

from .casework import SIGNIN_ALTERNATIVES, SIGNIN_COVERAGE_ACTION, Document, validate_case_revision
from .engine import digest, require
from .reports import validate_report

_CONFLICT_ACTION = "Resolve conflicts and supply missing coverage before drawing a conclusion."
HANDOFF_SCHEMA = "cops.soc-handoff/v1"
ALIAS = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
TEMPLATES = {
    "ask-interpretation": ("ask", "interpretation"),
    "interpretation-collection": ("interpretation", "collection"),
    "collection-analysis": ("collection", "analysis"),
    "analysis-review": ("analysis", "review"),
    "review-report": ("review", "report"),
    "shift-resume": ("any", "same"),
    "followup-interpretation": ("report", "interpretation"),
    "followup-analysis": ("report", "analysis"),
}


def _alias(value: Any) -> None:
    require(
        type(value) is str and ALIAS.fullmatch(value) is not None, "Handoff roles and owners must be opaque aliases."
    )


def _canonical(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def _template(template_id: str) -> tuple[str, str]:
    require(
        type(template_id) is str and template_id.endswith("/v1"), "Handoff template version is missing or unsupported."
    )
    name = template_id.removesuffix("/v1")
    require(name in TEMPLATES, "Handoff template is unsupported.")
    return TEMPLATES[name]


def build_handoff(
    case_revision: Mapping[str, object],
    *,
    template_id: str,
    producing_role: str,
    receiving_role: str,
    next_owner: str,
    expected_case_id: str | None = None,
    expected_revision: int | None = None,
) -> Document:
    """Build a deterministic handoff tied to exactly one immutable case revision."""
    case = validate_case_revision(case_revision)
    start, end = _template(template_id)
    for value in (producing_role, receiving_role, next_owner):
        _alias(value)
    require(
        expected_case_id is None or expected_case_id == case["case_id"],
        "Handoff case does not match the expected case.",
    )
    require(
        expected_revision is None or expected_revision == case["revision"],
        "Handoff revision does not match the expected revision.",
    )
    if start != "any":
        require(case["stage"] == start, "Handoff transition does not match the case stage.")
    return _envelope(case, template_id, producing_role, receiving_role, next_owner)


class _BoundHandoff(dict):
    """Keep the validated source available without serializing private evidence."""

    def __init__(self, body, case):
        super().__init__(body)
        self.case = case


def _details(case, template, report_ref, followup_ref):
    evidence = case["evidence"]
    claim = case["claims"][0]
    decision = claim["status"]
    if template == "ask-interpretation":
        return {
            "question_ref": case["request_ref"],
            "artifact_ref": evidence["export_digest"],
            "decision": "Assess unusual sign-in activity.",
            "ambiguity": "Confirm the account alias and time window if either changes.",
        }
    if template == "interpretation-collection":
        return {
            "question_ref": case["request_ref"],
            "access": "supplied exports only",
            "expected": "Full scoped sign-in window.",
            "prerequisites": [] if evidence["export_digest"] else ["Supply a redacted export."],
        }
    if template == "collection-analysis":
        return {
            "snapshot": evidence["export_digest"],
            "timestamps": {item["ref"]: item["event_time"] for item in evidence["observations"]},
            "gaps": [item["source"] for item in evidence["source_coverage"] if item["status"] != "complete"],
        }
    if template == "analysis-review":
        return {
            "proposed": decision,
            "support": claim["supporting_refs"],
            "conflicts": claim["conflicting_refs"],
            "confidence": claim["confidence"],
            "basis": case["limitations"] or ["Supporting indicators with complete supplied coverage."],
            "alternatives": list(SIGNIN_ALTERNATIVES),
        }
    if template == "review-report":
        return {
            "review": "Automated consistency check only",
            "audience": "case analyst",
            "dispositions": {claim["claim_id"]: decision},
            "reasons": case["limitations"] or ["Supported by supplied observations."],
            "restrictions": "Local redacted evidence only. No live access.",
        }
    if template == "shift-resume":
        action = "Review the scoped result."
        if decision == "unresolved":
            action = _CONFLICT_ACTION if claim["conflicting_refs"] else SIGNIN_COVERAGE_ACTION
        return {
            "report": report_ref,
            "decision": decision,
            "next_action": action,
            "approval": "Separate approval required for any expanded scope or live access.",
        }
    changed = template == "followup-interpretation"
    return {
        "question_ref": followup_ref,
        "report": report_ref,
        "scope_changed": changed,
        "reason": (
            "Reconfirm scope and supply a new export."
            if changed
            else "Same scope. Reuse this snapshot unless a new export is supplied."
        ),
    }


def _envelope(case, template_id, producer, receiver, owner, report_ref=None, followup_ref=None):
    start, end = _template(template_id)
    template = template_id.removesuffix("/v1")
    require(
        case["stage"] == "analysis" or start in {"any", case["stage"]},
        "Handoff transition does not match the case stage.",
    )
    for role in (producer, receiver, owner):
        _alias(role)
    if report_ref is not None:
        require(
            type(report_ref) is dict
            and set(report_ref) == {"id", "revision"}
            and type(report_ref["id"]) is str
            and re.fullmatch(r"report-[a-f0-9]{24}", report_ref["id"])
            and type(report_ref["revision"]) is int
            and report_ref["revision"] > 0,
            "Report reference is invalid.",
        )
    if template.startswith("followup-"):
        require(
            report_ref is not None and type(followup_ref) is str and HASH.fullmatch(followup_ref),
            "Follow-up requires a report and question reference.",
        )
    target = case["stage"] if end == "same" else end
    evidence_refs = [item["ref"] for item in case["evidence"]["observations"]]
    open_items = [
        {"claim_id": item["claim_id"], "status": item["status"]}
        for item in case["claims"]
        if item["status"] in {"unresolved", "not_observed"}
    ]
    body = {
        "schema_version": HANDOFF_SCHEMA,
        "template_id": template_id,
        "template_version": 1,
        "case_id": case["case_id"],
        "case_revision": case["revision"],
        "case_digest": case["case_digest"],
        "producing_role": producer,
        "receiving_role": receiver,
        "created_at": case["recorded_at"],
        "status": "ready",
        "transition": {"from": case["stage"] if start == "any" else start, "to": target},
        "allowed_evidence_refs": evidence_refs,
        "open_items": open_items,
        "ownership": {"next_owner": owner},
        "limitations": deepcopy(case["limitations"]),
        "scope": case["scope"],
        "source_coverage": case["evidence"]["source_coverage"],
        "details": _details(case, template, report_ref, followup_ref),
    }
    return _BoundHandoff(deepcopy({"handoff_id": digest(body), **body}), case)


def build_lifecycle(case_revision, report, *, followup_question=None, scope_changed=False):
    """Project the completed local stages, or route a question about a saved report."""
    case = validate_case_revision(case_revision)
    record = validate_report(report)
    require(
        case["stage"] == "analysis"
        and record["case"] == {"id": case["case_id"], "revision": case["revision"], "digest": case["case_digest"]},
        "Report does not match this analyzed case revision.",
    )
    reference = {"id": record["report_id"], "revision": record["revision"]}
    if followup_question is not None:
        require(
            type(followup_question) is str and 0 < len(followup_question.strip()) <= 2000,
            "Follow-up question is required.",
        )
        target = "interpretation" if scope_changed else "analysis"
        return [
            _envelope(
                case, f"followup-{target}/v1", "report", target, "case-analyst", reference, digest(followup_question)
            )
        ]
    names = (
        "ask-interpretation",
        "interpretation-collection",
        "collection-analysis",
        "analysis-review",
        "review-report",
    )
    stages = [_envelope(case, name + "/v1", *TEMPLATES[name], "case-analyst") for name in names]
    stages.append(_envelope(case, "shift-resume/v1", "report", "case-analyst", "case-analyst", reference))
    return stages


def validate_handoff(value: Mapping[str, object], *, case_revision: Mapping[str, object] | None = None) -> Document:
    """Rebuild every displayed field from the validated case before rendering."""
    require(isinstance(value, dict), "Handoff must be an object.")
    if case_revision is None:
        case_revision = getattr(value, "case", None)
    require(case_revision is not None, "Supply the referenced case revision to resume.")
    case = validate_case_revision(case_revision)
    require(
        value.get("case_id") == case["case_id"]
        and value.get("case_revision") == case["revision"]
        and value.get("case_digest") == case["case_digest"],
        "Handoff is not bound to the supplied case revision.",
    )
    require(
        type(value.get("details")) is dict and type(value.get("ownership")) is dict,
        "Handoff details or ownership are invalid.",
    )
    template = value.get("template_id")
    _template(template)
    expected = _envelope(
        case,
        template,
        value.get("producing_role"),
        value.get("receiving_role"),
        value["ownership"].get("next_owner"),
        value["details"].get("report"),
        value["details"].get("question_ref"),
    )
    require(value.get("transition") == expected["transition"], "Transition does not match template.")
    require(
        value.get("allowed_evidence_refs") == expected["allowed_evidence_refs"],
        "Handoff contains cross-case or omitted evidence references.",
    )
    require(
        value.get("open_items") == expected["open_items"],
        "Handoff open work does not match the supplied case revision.",
    )
    # Earlier v1 writers used the same conflict text for every unresolved shift.
    # Rebuild that exact archive, including its digest, without trusting supplied prose.
    if (
        template == "shift-resume/v1"
        and expected["details"]["next_action"] == SIGNIN_COVERAGE_ACTION
        and value["details"].get("next_action") == _CONFLICT_ACTION
    ):
        expected["details"]["next_action"] = _CONFLICT_ACTION
        del expected["handoff_id"]
        expected["handoff_id"] = digest(expected)
    require(_canonical(value) == _canonical(expected), "Handoff content does not match the case or template.")
    return expected


def render_handoff_markdown(handoff: Mapping[str, object]) -> str:
    """Render a safe human view with the same revision, transition, and open work."""
    value = validate_handoff(handoff)
    lines = [
        "# SOC case handoff",
        "",
        f"- Handoff: `{value['handoff_id']}`",
        f"- Template: `{value['template_id']}`",
        f"- Case: `{value['case_id']}` revision `{value['case_revision']}`",
        f"- Case digest: `{value['case_digest']}`",
        f"- Transition: `{value['transition']['from']}` to `{value['transition']['to']}`",
        f"- Producer: `{value['producing_role']}`",
        f"- Receiver: `{value['receiving_role']}`",
        f"- Next owner: `{value['ownership']['next_owner']}`",
        f"- Allowed evidence references: {len(value['allowed_evidence_refs'])}",
        "",
        "## Scope, source coverage and evidence",
        "",
        json.dumps(value["scope"], sort_keys=True),
        *(json.dumps(row, sort_keys=True) for row in value["source_coverage"]),
        *(f"- `{ref}`" for ref in value["allowed_evidence_refs"]),
        "",
        "## Transfer details",
        "",
        *(f"- {name}: {json.dumps(item, sort_keys=True)}" for name, item in value["details"].items()),
        "",
        "## Open items",
        "",
    ]
    if value["open_items"]:
        lines.extend(f"- `{item['claim_id']}`: {item['status']}" for item in value["open_items"])
    else:
        lines.append("- None recorded.")
    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {item}" for item in value["limitations"] or ["None recorded."])
    return "\n".join(lines) + "\n"


def write_handoff_version(out_dir: Path, handoff: Mapping[str, object]) -> Document:
    """Write owner-only JSON and Markdown; exact retries return unchanged."""
    value = validate_handoff(handoff)
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(out_dir.is_dir() and not out_dir.is_symlink(), "Handoff directory must be a real directory.")
    stem = f"handoff-{value['handoff_id']}"
    artifacts = {
        out_dir / f"{stem}.json": _canonical(value),
        out_dir / f"{stem}.md": render_handoff_markdown(value).encode("utf-8"),
    }
    existing = [path.exists() for path in artifacts]
    if any(existing):
        require(
            all(existing)
            and all(
                path.is_file() and not path.is_symlink() and path.read_bytes() == content
                for path, content in artifacts.items()
            ),
            "Handoff path already contains incomplete or different content.",
        )
        return {"status": "unchanged", "handoff_id": value["handoff_id"], "paths": [str(path) for path in artifacts]}
    written: list[Path] = []
    try:
        for path, content in artifacts.items():
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            # Roll back even a partial export if a write, flush or sync fails.
            written.append(path)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
    except BaseException:
        for path in written:
            path.unlink(missing_ok=True)
        raise
    return {"status": "written", "handoff_id": value["handoff_id"], "paths": [str(path) for path in artifacts]}
