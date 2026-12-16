"""Local-only, immutable SOC case revisions for redacted Entra exports.

This module deliberately accepts a small allowlisted export shape. It never stores
the analyst's original question or raw provider records, and it has no network
dependencies.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any

from .engine import digest, require, utc

Document = dict[str, Any]
CASE_SCHEMA = "cops.soc-case-revision/v1"
ENTRA_SCHEMA = "cops.redacted-entra-export/v1"
REPORT_SCHEMA = "cops.soc-report-input/v1"
BRIEF_SCHEMA = "cops.soc-brief/v1"
ALIAS = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
SOURCES = {"entra-signins", "entra-device"}
COVERAGE = {"complete", "partial", "unavailable"}
DISPOSITIONS = {"supports", "conflicts", "neutral"}


def _fields(value: Any, names: str) -> None:
    require(type(value) is dict and set(value) == set(names.split()),
            "Object has missing or unknown fields.")


def _alias(value: Any) -> None:
    require(type(value) is str and ALIAS.fullmatch(value) is not None,
            "Expected an opaque lowercase alias, not a raw identifier.")


def _hash(value: Any) -> None:
    require(type(value) is str and HASH.fullmatch(value) is not None,
            "Expected a SHA-256 reference.")


def _canonical(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True,
                       allow_nan=False) + "\n").encode("utf-8")


def _scope(value: Any) -> Document:
    _fields(value, "tenant_alias account_alias start end")
    _alias(value["tenant_alias"])
    _alias(value["account_alias"])
    require(utc(value["start"]) < utc(value["end"]),
            "Scope time interval must increase.")
    return deepcopy(value)


def _redacted_export(value: Mapping[str, object]) -> Document:
    require(type(value) is dict, "Redacted Entra export must be an object.")
    _fields(value, "schema_version exported_at scope coverage observations")
    require(value["schema_version"] == ENTRA_SCHEMA,
            "Unsupported redacted Entra export schema.")
    utc(value["exported_at"])
    scope = _scope(value["scope"])
    require(type(value["coverage"]) is list and 0 < len(value["coverage"]) <= 16,
            "Coverage must be a bounded non-empty list.")
    coverage: list[Document] = []
    covered_sources: set[str] = set()
    for item in value["coverage"]:
        _fields(item, "source status start end")
        require(item["source"] in SOURCES and item["source"] not in covered_sources,
                "Coverage source is unsupported or duplicated.")
        require(item["status"] in COVERAGE, "Coverage status is unsupported.")
        require(scope["start"] <= item["start"] and item["end"] <= scope["end"] and
                utc(item["start"]) < utc(item["end"]),
                "Coverage window is outside the case scope.")
        covered_sources.add(item["source"])
        coverage.append(deepcopy(item))
    require("entra-signins" in covered_sources,
            "Sign-in coverage is required, including an explicit empty result.")

    require(type(value["observations"]) is list and len(value["observations"]) <= 5000,
            "Observations must be a bounded list.")
    observations: list[Document] = []
    refs: set[str] = set()
    for item in value["observations"]:
        _fields(item, "ref event_time source account_alias device_alias location_alias result risk device_state disposition")
        _hash(item["ref"])
        require(item["ref"] not in refs, "Observation reference is duplicated.")
        require(item["source"] in covered_sources, "Observation source lacks coverage.")
        require(scope["start"] <= item["event_time"] < scope["end"],
                "Observation is outside the case scope.")
        utc(item["event_time"])
        require(item["account_alias"] == scope["account_alias"],
                "Observation account is outside the case scope.")
        _alias(item["account_alias"])
        for name in ("device_alias", "location_alias"):
            require(item[name] is None or
                    (type(item[name]) is str and ALIAS.fullmatch(item[name]) is not None),
                    "Observation identifiers must be opaque aliases.")
        require(item["result"] in {"success", "failure"},
                "Observation result is unsupported.")
        require(item["risk"] in {"low", "medium", "high", "unknown"},
                "Observation risk is unsupported.")
        require(item["device_state"] in
                {"managed", "unmanaged", "unknown", "unavailable"},
                "Observation device state is unsupported.")
        require(item["disposition"] in DISPOSITIONS,
                "Observation disposition is unsupported.")
        refs.add(item["ref"])
        observations.append(deepcopy(item))
    return {
        "schema_version": ENTRA_SCHEMA,
        "exported_at": value["exported_at"],
        "scope": scope,
        "coverage": sorted(coverage, key=lambda item: item["source"]),
        "observations": sorted(observations, key=lambda item: (item["event_time"], item["ref"])),
    }


def _evidence(export: Document) -> Document:
    observations = export["observations"]
    counts = {item["source"]: 0 for item in export["coverage"]}
    for item in observations:
        counts[item["source"]] += 1
    coverage = [
        {**item, "match_count": counts[item["source"]]}
        for item in export["coverage"]
    ]
    return {
        "export_digest": digest(export),
        "source_coverage": coverage,
        "observations": deepcopy(observations),
    }


def _analysis(evidence: Document) -> tuple[list[Document], list[str]]:
    observations = evidence["observations"]
    supports = [item["ref"] for item in observations if item["disposition"] == "supports"]
    conflicts = [item["ref"] for item in observations if item["disposition"] == "conflicts"]
    incomplete = [item["source"] for item in evidence["source_coverage"]
                  if item["status"] != "complete"]
    signins = next(item for item in evidence["source_coverage"]
                   if item["source"] == "entra-signins")
    if supports and not conflicts and not incomplete:
        status, confidence = "supported", "moderate"
    elif not observations and signins["status"] == "complete" and not incomplete:
        status, confidence = "not_observed", "moderate"
    else:
        status, confidence = "unresolved", "insufficient"
    limitations: list[str] = []
    if conflicts:
        limitations.append("Conflicting sign-in observations remain unresolved.")
    if incomplete:
        limitations.append("Unavailable or partial source coverage limits the conclusion.")
    if not observations:
        limitations.append("The supplied sign-in source returned no matching observations.")
    claim = {
        "claim_id": "claim-unusual-signin",
        "summary": "Unusual sign-in activity occurred for the scoped account alias.",
        "status": status,
        "confidence": confidence,
        "supporting_refs": supports,
        "conflicting_refs": conflicts,
    }
    return [claim], limitations


def _seal(case: Document) -> Document:
    result = deepcopy(case)
    result["case_digest"] = digest(result)
    return result


def create_case_revision(question: str, entra_export: Mapping[str, object], *,
                         case_id: str) -> Document:
    """Create revision zero from one ordinary question and a redacted export."""
    require(type(question) is str and 0 < len(question) <= 2000,
            "Question must be bounded non-empty text.")
    _alias(case_id)
    export = _redacted_export(entra_export)
    evidence = _evidence(export)
    claims, limitations = _analysis(evidence)
    return _seal({
        "schema_version": CASE_SCHEMA,
        "case_id": case_id,
        "revision": 0,
        "previous_revision": None,
        "previous_digest": None,
        "recorded_at": export["exported_at"],
        "request_ref": digest({"question": question}),
        "stage": "analysis",
        "scope": export["scope"],
        "evidence": evidence,
        "claims": claims,
        "limitations": limitations,
        "change": {"kind": "created", "added_refs": [item["ref"] for item in evidence["observations"]],
                   "removed_refs": []},
    })


def validate_case_revision(value: Mapping[str, object]) -> Document:
    """Validate a sealed immutable case revision and return a defensive copy."""
    require(type(value) is dict, "Case revision must be an object.")
    _fields(value, "schema_version case_id revision previous_revision previous_digest recorded_at request_ref stage scope evidence claims limitations change case_digest")
    require(value["schema_version"] == CASE_SCHEMA, "Unsupported case revision schema.")
    _alias(value["case_id"])
    require(type(value["revision"]) is int and 0 <= value["revision"] <= 999999,
            "Case revision is invalid.")
    if value["revision"] == 0:
        require(value["previous_revision"] is None and value["previous_digest"] is None,
                "Initial revision cannot have a predecessor.")
    else:
        require(value["previous_revision"] == value["revision"] - 1,
                "Case predecessor revision is invalid.")
        _hash(value["previous_digest"])
    utc(value["recorded_at"])
    _hash(value["request_ref"])
    require(value["stage"] in {"interpretation", "analysis", "review", "report"},
            "Case stage is unsupported.")
    _scope(value["scope"])
    _fields(value["evidence"], "export_digest source_coverage observations")
    if value["evidence"]["export_digest"] is not None:
        _hash(value["evidence"]["export_digest"])
    require(type(value["evidence"]["source_coverage"]) is list and
            type(value["evidence"]["observations"]) is list,
            "Case evidence lists are invalid.")
    refs: set[str] = set()
    for item in value["evidence"]["observations"]:
        _fields(item, "ref event_time source account_alias device_alias location_alias result risk device_state disposition")
        _hash(item["ref"])
        require(item["ref"] not in refs, "Observation reference is duplicated.")
        require(item["source"] in SOURCES, "Observation source is unsupported.")
        require(value["scope"]["start"] <= item["event_time"] < value["scope"]["end"],
                "Observation is outside the case scope.")
        utc(item["event_time"])
        require(item["account_alias"] == value["scope"]["account_alias"],
                "Observation account is outside the case scope.")
        _alias(item["account_alias"])
        for name in ("device_alias", "location_alias"):
            require(item[name] is None or
                    (type(item[name]) is str and ALIAS.fullmatch(item[name]) is not None),
                    "Observation identifiers must be opaque aliases.")
        require(item["result"] in {"success", "failure"} and
                item["risk"] in {"low", "medium", "high", "unknown"} and
                item["device_state"] in
                {"managed", "unmanaged", "unknown", "unavailable"} and
                item["disposition"] in DISPOSITIONS,
                "Observation classification is unsupported.")
        refs.add(item["ref"])
    coverage_sources: set[str] = set()
    for item in value["evidence"]["source_coverage"]:
        _fields(item, "source status start end match_count")
        require(item["source"] in SOURCES and item["source"] not in coverage_sources,
                "Coverage source is unsupported or duplicated.")
        require(item["status"] in COVERAGE, "Coverage status is unsupported.")
        require(value["scope"]["start"] <= item["start"] and
                item["end"] <= value["scope"]["end"] and
                utc(item["start"]) < utc(item["end"]),
                "Coverage window is outside the case scope.")
        require(type(item["match_count"]) is int and item["match_count"] >= 0,
                "Coverage match count is invalid.")
        require(item["match_count"] == sum(obs["source"] == item["source"]
                                           for obs in value["evidence"]["observations"]),
                "Coverage match count disagrees with observations.")
        coverage_sources.add(item["source"])
    require(all(item["source"] in coverage_sources
                for item in value["evidence"]["observations"]),
            "Observation source lacks coverage.")
    require(type(value["claims"]) is list and len(value["claims"]) <= 32,
            "Claims must be a bounded list.")
    supporting_observations = {
        item["ref"] for item in value["evidence"]["observations"]
        if item["disposition"] == "supports"
    }
    conflicting_observations = {
        item["ref"] for item in value["evidence"]["observations"]
        if item["disposition"] == "conflicts"
    }
    all_sources_complete = bool(value["evidence"]["source_coverage"]) and all(
        item["status"] == "complete" for item in value["evidence"]["source_coverage"]
    )
    complete_empty_signins = any(
        item["source"] == "entra-signins" and item["status"] == "complete" and
        item["match_count"] == 0
        for item in value["evidence"]["source_coverage"]
    )
    claim_ids: set[str] = set()
    for claim in value["claims"]:
        _fields(claim, "claim_id summary status confidence supporting_refs conflicting_refs")
        _alias(claim["claim_id"])
        require(claim["claim_id"] not in claim_ids, "Claim ID is duplicated.")
        claim_ids.add(claim["claim_id"])
        require(claim["status"] in {"supported", "not_observed", "unresolved"},
                "Claim status is unsupported.")
        require(claim["confidence"] in {"moderate", "insufficient"},
                "Claim confidence is unsupported.")
        for name in ("supporting_refs", "conflicting_refs"):
            require(type(claim[name]) is list and len(claim[name]) == len(set(claim[name])) and
                    set(claim[name]) <= refs, "Claim references are invalid.")
        require(not (set(claim["supporting_refs"]) & set(claim["conflicting_refs"])),
                "Claim evidence cannot both support and conflict.")
        require(set(claim["supporting_refs"]) <= supporting_observations and
                set(claim["conflicting_refs"]) <= conflicting_observations,
                "Claim references disagree with observation dispositions.")
        if claim["status"] == "supported":
            require(bool(claim["supporting_refs"]) and
                    not claim["conflicting_refs"] and all_sources_complete and
                    claim["confidence"] == "moderate",
                    "Supported claim semantics are invalid.")
        elif claim["status"] == "not_observed":
            require(not claim["supporting_refs"] and not claim["conflicting_refs"] and
                    not value["evidence"]["observations"] and all_sources_complete and
                    complete_empty_signins and claim["confidence"] == "moderate",
                    "Not-observed claim semantics are invalid.")
        else:
            require(claim["confidence"] == "insufficient",
                    "Unresolved claim semantics are invalid.")
    require(type(value["limitations"]) is list and
            all(type(item) is str and 0 < len(item) <= 200 for item in value["limitations"]),
            "Case limitations are invalid.")
    _fields(value["change"], "kind added_refs removed_refs")
    require(value["change"]["kind"] in {"created", "evidence", "scope"},
            "Case change kind is unsupported.")
    for name in ("added_refs", "removed_refs"):
        require(type(value["change"][name]) is list and
                all(type(item) is str and HASH.fullmatch(item) for item in value["change"][name]),
                "Case change references are invalid.")
    _hash(value["case_digest"])
    body = {key: deepcopy(item) for key, item in value.items() if key != "case_digest"}
    require(digest(body) == value["case_digest"], "Case revision digest does not match content.")
    return deepcopy(value)


def revise_case(previous: Mapping[str, object], question: str,
                entra_export: Mapping[str, object]) -> Document:
    """Add supplied evidence, or return the exact revision for an identical retry."""
    prior = validate_case_revision(previous)
    export = _redacted_export(entra_export)
    require(export["scope"] == prior["scope"],
            "Scope changes must be recorded before collecting new evidence.")
    request_ref = digest({"question": question})
    export_digest = digest(export)
    if request_ref == prior["request_ref"] and export_digest == prior["evidence"]["export_digest"]:
        return prior
    evidence = _evidence(export)
    claims, limitations = _analysis(evidence)
    old_refs = {item["ref"] for item in prior["evidence"]["observations"]}
    new_refs = {item["ref"] for item in evidence["observations"]}
    return _seal({
        "schema_version": CASE_SCHEMA,
        "case_id": prior["case_id"],
        "revision": prior["revision"] + 1,
        "previous_revision": prior["revision"],
        "previous_digest": prior["case_digest"],
        "recorded_at": export["exported_at"],
        "request_ref": request_ref,
        "stage": "analysis",
        "scope": export["scope"],
        "evidence": evidence,
        "claims": claims,
        "limitations": limitations,
        "change": {"kind": "evidence", "added_refs": sorted(new_refs - old_refs),
                   "removed_refs": sorted(old_refs - new_refs)},
    })


def change_scope(previous: Mapping[str, object], question: str, scope: Mapping[str, object], *,
                 recorded_at: str) -> Document:
    """Record a new boundary before any collection for that boundary."""
    prior = validate_case_revision(previous)
    require(type(question) is str and 0 < len(question) <= 2000,
            "Question must be bounded non-empty text.")
    new_scope = _scope(scope)
    require(new_scope != prior["scope"], "New scope must differ from the prior scope.")
    utc(recorded_at)
    return _seal({
        "schema_version": CASE_SCHEMA,
        "case_id": prior["case_id"],
        "revision": prior["revision"] + 1,
        "previous_revision": prior["revision"],
        "previous_digest": prior["case_digest"],
        "recorded_at": recorded_at,
        "request_ref": digest({"question": question}),
        "stage": "interpretation",
        "scope": new_scope,
        "evidence": {"export_digest": None, "source_coverage": [], "observations": []},
        "claims": [{"claim_id": "claim-unusual-signin",
                    "summary": "Unusual sign-in activity occurred for the scoped account alias.",
                    "status": "unresolved", "confidence": "insufficient",
                    "supporting_refs": [], "conflicting_refs": []}],
        "limitations": ["No evidence has been supplied for the revised scope."],
        "change": {"kind": "scope", "added_refs": [], "removed_refs": []},
    })


def build_investigation_brief(case_revision: Mapping[str, object]) -> Document:
    """Build a safe, scoped brief without raw question or provider records."""
    case = validate_case_revision(case_revision)
    return {
        "schema_version": BRIEF_SCHEMA,
        "case_id": case["case_id"],
        "revision": case["revision"],
        "case_digest": case["case_digest"],
        "stage": case["stage"],
        "scope": deepcopy(case["scope"]),
        "claims": deepcopy(case["claims"]),
        "source_coverage": deepcopy(case["evidence"]["source_coverage"]),
        "limitations": deepcopy(case["limitations"]),
    }


def build_report_snapshot(case_revision: Mapping[str, object]) -> Document:
    """Return the stable, plain Mapping boundary consumed by report builders."""
    case = validate_case_revision(case_revision)
    coverage = [
        {"source_id": item["source"], "status": item["status"],
         "start": item["start"], "end": item["end"],
         "result_count": item["match_count"]}
        for item in case["evidence"]["source_coverage"]
    ]
    def report_claim(claim: Document) -> Document:
        supporting = deepcopy(claim["supporting_refs"])
        conflicting = deepcopy(claim["conflicting_refs"])
        if claim["status"] == "supported":
            status = "assessment"
        elif supporting and conflicting:
            status = "contested"
        else:
            # Coverage and observation_refs retain the audit trail, but an
            # incomplete or empty source cannot substantiate a negative claim.
            status, supporting, conflicting = "unknown", [], []
        return {
            "claim_id": claim["claim_id"],
            "summary": claim["summary"],
            "status": status,
            "confidence": "unknown" if claim["confidence"] == "insufficient" else claim["confidence"],
            "supporting_refs": supporting,
            "conflicting_refs": conflicting,
        }
    return {
        "schema_version": REPORT_SCHEMA,
        "case_id": case["case_id"],
        "revision": case["revision"],
        "case_digest": case["case_digest"],
        "scope": deepcopy(case["scope"]),
        "evidence": {
            "source_counts": {item["source_id"]: item["result_count"] for item in coverage},
            "source_coverage": coverage,
            "observation_refs": [item["ref"] for item in case["evidence"]["observations"]],
        },
        "claims": [report_claim(claim) for claim in case["claims"]],
        "limitations": deepcopy(case["limitations"]),
    }


def write_case_revision(case_dir: Path, case_revision: Mapping[str, object]) -> Document:
    """Create an owner-only immutable revision; identical retries are idempotent."""
    case = validate_case_revision(case_revision)
    case_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(case_dir.is_dir() and not case_dir.is_symlink(),
            "Case directory must be a real directory.")
    path = case_dir / f"case-r{case['revision']:04d}.json"
    encoded = _canonical(case)
    if path.exists():
        require(path.is_file() and not path.is_symlink() and path.read_bytes() == encoded,
                "Case revision path already contains different content.")
        return {"status": "unchanged", "path": str(path), "case_digest": case["case_digest"]}
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return {"status": "written", "path": str(path), "case_digest": case["case_digest"]}
