"""Validated, versioned, redacted SOC lifecycle handoffs."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any

from .casework import Document, validate_case_revision
from .engine import digest, require, utc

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
    require(type(value) is str and ALIAS.fullmatch(value) is not None,
            "Handoff roles and owners must be opaque aliases.")


def _canonical(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True,
                       allow_nan=False) + "\n").encode("utf-8")


def _template(template_id: str) -> tuple[str, str]:
    require(type(template_id) is str and template_id.endswith("/v1"),
            "Handoff template version is missing or unsupported.")
    name = template_id.removesuffix("/v1")
    require(name in TEMPLATES, "Handoff template is unsupported.")
    return TEMPLATES[name]


def build_handoff(case_revision: Mapping[str, object], *, template_id: str,
                  producing_role: str, receiving_role: str, next_owner: str,
                  expected_case_id: str | None = None,
                  expected_revision: int | None = None) -> Document:
    """Build a deterministic handoff tied to exactly one immutable case revision."""
    case = validate_case_revision(case_revision)
    start, end = _template(template_id)
    for value in (producing_role, receiving_role, next_owner):
        _alias(value)
    require(expected_case_id is None or expected_case_id == case["case_id"],
            "Handoff case does not match the expected case.")
    require(expected_revision is None or expected_revision == case["revision"],
            "Handoff revision does not match the expected revision.")
    if start != "any":
        require(case["stage"] == start,
                "Handoff transition does not match the case stage.")
    target = case["stage"] if end == "same" else end
    evidence_refs = [item["ref"] for item in case["evidence"]["observations"]]
    open_items = [{"claim_id": item["claim_id"], "status": item["status"]}
                  for item in case["claims"] if item["status"] in {"unresolved", "not_observed"}]
    body = {
        "schema_version": HANDOFF_SCHEMA,
        "template_id": template_id,
        "template_version": 1,
        "case_id": case["case_id"],
        "case_revision": case["revision"],
        "case_digest": case["case_digest"],
        "producing_role": producing_role,
        "receiving_role": receiving_role,
        "created_at": case["recorded_at"],
        "status": "ready",
        "transition": {"from": case["stage"], "to": target},
        "allowed_evidence_refs": evidence_refs,
        "open_items": open_items,
        "ownership": {"next_owner": next_owner},
        "limitations": deepcopy(case["limitations"]),
    }
    return {"handoff_id": digest(body), **body}


def validate_handoff(value: Mapping[str, object], *,
                     case_revision: Mapping[str, object] | None = None) -> Document:
    """Validate envelope shape, content digest, transition, and optional case binding."""
    require(type(value) is dict, "Handoff must be an object.")
    expected = {"handoff_id", "schema_version", "template_id", "template_version",
                "case_id", "case_revision", "case_digest", "producing_role",
                "receiving_role", "created_at", "status", "transition",
                "allowed_evidence_refs", "open_items", "ownership", "limitations"}
    require(set(value) == expected, "Handoff has missing or unknown fields.")
    require(value["schema_version"] == HANDOFF_SCHEMA and value["template_version"] == 1,
            "Handoff schema or template version is unsupported.")
    template_start, template_end = _template(value["template_id"])
    require(type(value["handoff_id"]) is str and HASH.fullmatch(value["handoff_id"]) is not None,
            "Handoff ID is invalid.")
    body = {key: deepcopy(item) for key, item in value.items() if key != "handoff_id"}
    require(digest(body) == value["handoff_id"], "Handoff ID does not match content.")
    _alias(value["case_id"])
    require(type(value["case_revision"]) is int and value["case_revision"] >= 0,
            "Handoff case revision is invalid.")
    require(type(value["case_digest"]) is str and HASH.fullmatch(value["case_digest"]) is not None,
            "Handoff case digest is invalid.")
    for name in ("producing_role", "receiving_role"):
        _alias(value[name])
    utc(value["created_at"])
    require(value["status"] == "ready", "Handoff status is unsupported.")
    require(type(value["transition"]) is dict and set(value["transition"]) == {"from", "to"},
            "Handoff transition is invalid.")
    require(type(value["transition"]["from"]) is str and
            type(value["transition"]["to"]) is str and
            (template_start == "any" or value["transition"]["from"] == template_start) and
            (template_end == "same"
             and value["transition"]["to"] == value["transition"]["from"] or
             template_end != "same" and value["transition"]["to"] == template_end),
            "Handoff transition does not match its template.")
    require(type(value["allowed_evidence_refs"]) is list and
            len(value["allowed_evidence_refs"]) == len(set(value["allowed_evidence_refs"])) and
            all(type(item) is str and HASH.fullmatch(item) for item in value["allowed_evidence_refs"]),
            "Handoff evidence references are invalid.")
    require(type(value["open_items"]) is list and len(value["open_items"]) <= 32 and
            type(value["ownership"]) is dict and
            set(value["ownership"]) == {"next_owner"}, "Handoff work ownership is invalid.")
    for item in value["open_items"]:
        require(type(item) is dict and set(item) == {"claim_id", "status"},
                "Handoff open item is invalid.")
        _alias(item["claim_id"])
        require(item["status"] in {"unresolved", "not_observed"},
                "Handoff open item status is invalid.")
    _alias(value["ownership"]["next_owner"])
    require(type(value["limitations"]) is list and
            all(type(item) is str and 0 < len(item) <= 200 for item in value["limitations"]),
            "Handoff limitations are invalid.")
    if case_revision is not None:
        case = validate_case_revision(case_revision)
        require(value["case_id"] == case["case_id"] and
                value["case_revision"] == case["revision"] and
                value["case_digest"] == case["case_digest"],
                "Handoff is not bound to the supplied case revision.")
        require(value["transition"]["from"] == case["stage"],
                "Handoff transition does not match the supplied case stage.")
        expected_refs = [item["ref"] for item in case["evidence"]["observations"]]
        require(value["allowed_evidence_refs"] == expected_refs,
                "Handoff contains cross-case or omitted evidence references.")
        expected_open_items = [
            {"claim_id": item["claim_id"], "status": item["status"]}
            for item in case["claims"] if item["status"] in {"unresolved", "not_observed"}
        ]
        require(value["open_items"] == expected_open_items,
                "Handoff open work does not match the supplied case revision.")
        require(value["limitations"] == case["limitations"],
                "Handoff limitations do not match the supplied case revision.")
        require(value["created_at"] == case["recorded_at"],
                "Handoff timestamp does not match the supplied case revision.")
    return deepcopy(value)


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
    require(out_dir.is_dir() and not out_dir.is_symlink(),
            "Handoff directory must be a real directory.")
    stem = f"handoff-{value['handoff_id']}"
    artifacts = {
        out_dir / f"{stem}.json": _canonical(value),
        out_dir / f"{stem}.md": render_handoff_markdown(value).encode("utf-8"),
    }
    existing = [path.exists() for path in artifacts]
    if any(existing):
        require(all(existing) and all(path.is_file() and not path.is_symlink() and
                                      path.read_bytes() == content
                                      for path, content in artifacts.items()),
                "Handoff path already contains incomplete or different content.")
        return {"status": "unchanged", "handoff_id": value["handoff_id"],
                "paths": [str(path) for path in artifacts]}
    written: list[Path] = []
    try:
        for path, content in artifacts.items():
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            written.append(path)
    except BaseException:
        for path in written:
            path.unlink(missing_ok=True)
        raise
    return {"status": "written", "handoff_id": value["handoff_id"],
            "paths": [str(path) for path in artifacts]}
