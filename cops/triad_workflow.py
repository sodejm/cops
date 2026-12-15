"""Durable, bounded offline Triad review state over :mod:`orchestration_store`.

Actor names are routing labels, not authenticated identities. A completed
workflow records review state only and never grants permission to execute.
"""

from __future__ import annotations

import json
import re
from copy import deepcopy
from typing import Any

from cops.orchestration_store import RunConflict, RunIntegrityError, RunStore

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_RUN_ID = re.compile(r"[0-9a-f]{32}\Z")
_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,63}\Z")
_ROLES = ("primary", "skeptic", "auditor")
_POLICY_FIELDS = {"schema_version", "run_id", "plan_sha256", "critical", "revision_limit"}
_RESULT_FIELDS = {
    "schema_version",
    "run_id",
    "plan_sha256",
    "handoff_id",
    "predecessor_handoff_id",
    "role",
    "revision",
    "material_objection",
    "authorization_expansion",
    "objections",
}
MAX_STATE_RESPONSE_BYTES = 1048576


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _json_object(raw: bytes) -> dict[str, Any]:
    if not isinstance(raw, bytes) or len(raw) > 65536:
        raise ValueError("result must be bounded JSON bytes")
    try:
        value = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("result must be valid UTF-8 JSON") from error
    if not isinstance(value, dict):
        raise ValueError("result must be a JSON object")
    return value


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _identifier(value: Any, name: str) -> str:
    if not isinstance(value, str) or _LABEL.fullmatch(value) is None:
        raise ValueError(f"{name} must be a bounded identifier")
    return value


def _validate_policy(value: dict[str, Any], run: dict[str, Any]) -> dict[str, Any]:
    if set(value) != _POLICY_FIELDS or value.get("schema_version") != "cops.triad-policy/v1":
        raise RunIntegrityError("invalid Triad policy evidence")
    if value.get("run_id") != run["run_id"] or value.get("plan_sha256") != run["plan_sha256"]:
        raise RunIntegrityError("Triad policy binding mismatch")
    critical, limit = value.get("critical"), value.get("revision_limit")
    if type(critical) is not bool or type(limit) is not int or not 0 <= limit <= 3:
        raise RunIntegrityError("invalid Triad revision policy")
    if not critical and limit != 0:
        raise RunIntegrityError("normal Triad policy cannot contain revisions")
    return value


def _validate_result(value: dict[str, Any]) -> dict[str, Any]:
    if set(value) != _RESULT_FIELDS or value.get("schema_version") != "cops.triad-result/v1":
        raise ValueError("result must use the closed cops.triad-result/v1 envelope")
    if not isinstance(value.get("run_id"), str) or _RUN_ID.fullmatch(value["run_id"]) is None:
        raise ValueError("result run_id is invalid")
    if not isinstance(value.get("plan_sha256"), str) or _DIGEST.fullmatch(value["plan_sha256"]) is None:
        raise ValueError("result plan_sha256 is invalid")
    _identifier(value.get("handoff_id"), "handoff_id")
    _identifier(value.get("predecessor_handoff_id"), "predecessor_handoff_id")
    if value.get("role") not in _ROLES:
        raise ValueError("result role is invalid")
    if type(value.get("revision")) is not int or not 0 <= value["revision"] <= 3:
        raise ValueError("result revision is invalid")
    if type(value.get("material_objection")) is not bool or type(value.get("authorization_expansion")) is not bool:
        raise ValueError("result decision flags must be booleans")
    objections = value.get("objections")
    if not isinstance(objections, list) or len(objections) > 32:
        raise ValueError("result objections must be a bounded list")
    for objection in objections:
        if not isinstance(objection, dict) or set(objection) != {"code", "summary"}:
            raise ValueError("each objection must contain only code and summary")
        _identifier(objection.get("code"), "objection code")
        if not isinstance(objection.get("summary"), str) or not 1 <= len(objection["summary"]) <= 1024:
            raise ValueError("objection summary must be bounded text")
    if value["material_objection"] and not objections:
        raise ValueError("a material objection requires an objection record")
    return value


class TriadWorkflow:
    """Persist and replay normal or critical offline review results."""

    def __init__(self, store: RunStore) -> None:
        if not isinstance(store, RunStore):
            raise TypeError("store must be a RunStore")
        self.store = store

    @staticmethod
    def _start_policy(plan_sha256: str, critical: bool, revision_limit: int | None) -> int:
        if type(critical) is not bool:
            raise ValueError("critical must be a boolean")
        if revision_limit is None:
            limit = 2 if critical else 0
        else:
            if type(revision_limit) is not int or not 0 <= revision_limit <= 3:
                raise ValueError("revision_limit must be between zero and three")
            limit = revision_limit
        if not critical and limit != 0:
            raise ValueError("normal runs cannot configure review revisions")
        if not isinstance(plan_sha256, str) or _DIGEST.fullmatch(plan_sha256) is None:
            raise ValueError("plan_sha256 must be a lowercase SHA-256 digest")
        return limit

    def start(self, plan_sha256: str, *, critical: bool, revision_limit: int | None = None) -> dict[str, Any]:
        limit = self._start_policy(plan_sha256, critical, revision_limit)
        if self.store._capacity_root is not None:
            raise RunConflict("shared capacity requires an idempotent Triad start")

        run = self.store.create_run(plan_sha256)
        policy = {
            "schema_version": "cops.triad-policy/v1",
            "run_id": run["run_id"],
            "plan_sha256": plan_sha256,
            "critical": critical,
            "revision_limit": limit,
        }
        self.store.append_transition(
            run["run_id"],
            0,
            {"handoff_id": "triad-policy", "from_actor": "coordinator", "to_actor": "primary"},
            _canonical(policy),
        )
        return self.resume(run["run_id"])

    def start_idempotent(
        self, request_id: str, plan_sha256: str, critical: bool, revision_limit: int | None = None
    ) -> dict[str, Any]:
        """Recover the same verified run for a checkout-bound request ID."""

        limit = self._start_policy(plan_sha256, critical, revision_limit)
        normalized = _canonical({"plan_sha256": plan_sha256, "critical": critical, "revision_limit": limit})

        def policy_for_run(run_id: str) -> bytes:
            return _canonical(
                {
                    "schema_version": "cops.triad-policy/v1",
                    "run_id": run_id,
                    "plan_sha256": plan_sha256,
                    "critical": critical,
                    "revision_limit": limit,
                }
            )

        run = self.store.create_run_idempotent(
            request_id,
            plan_sha256,
            normalized,
            {"handoff_id": "triad-policy", "from_actor": "coordinator", "to_actor": "primary"},
            policy_for_run,
        )
        return self.resume(run["run_id"])

    def submit(self, run_id: str, expected_version: int, role: str, evidence: bytes) -> dict[str, Any]:
        state = self.resume(run_id)
        if type(expected_version) is not int or expected_version != state["version"]:
            raise RunConflict("stale Triad result")
        if state["status"] != "waiting":
            raise RunConflict("Triad workflow is terminal")
        if role not in _ROLES or role != state["expected_role"]:
            raise ValueError("trusted role does not match the expected role")
        value = _validate_result(_json_object(evidence))
        bindings = {
            "run_id": state["run_id"],
            "plan_sha256": state["plan_sha256"],
            "predecessor_handoff_id": state["predecessor_handoff_id"],
            "role": state["expected_role"],
            "revision": state["revision"],
        }
        for name, expected in bindings.items():
            if value[name] != expected:
                raise ValueError(f"result {name} does not match the durable workflow")
        if value["handoff_id"] in state["handoff_ids"]:
            raise RunConflict("duplicate Triad handoff")

        target = self._target_after(state, value)
        projected = deepcopy(state)
        projected["version"] = expected_version + 1
        self._apply_result(projected, value)
        envelope = {"schema_version": "cops.triad-response/v1", "ok": True, "result": projected}
        if (
            len(json.dumps(envelope, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii"))
            > MAX_STATE_RESPONSE_BYTES
        ):
            raise ValueError("Triad state exceeds the bounded response size")
        self.store.append_transition(
            run_id,
            expected_version,
            {"handoff_id": value["handoff_id"], "from_actor": role, "to_actor": target},
            evidence,
        )
        return self.resume(run_id)

    @staticmethod
    def _target_after(state: dict[str, Any], result: dict[str, Any]) -> str:
        if result["authorization_expansion"] or not state["critical"]:
            return "coordinator"
        if result["role"] == "primary":
            return "skeptic"
        if result["role"] == "skeptic":
            return "auditor"
        material = state["round_has_material_objection"] or result["material_objection"]
        return "primary" if material and state["revision"] < state["revision_limit"] else "coordinator"

    @staticmethod
    def _apply_result(state: dict[str, Any], value: dict[str, Any]) -> None:
        for objection in value["objections"]:
            state["objection_log"].append(
                {
                    **objection,
                    "material": value["material_objection"],
                    "role": value["role"],
                    "revision": value["revision"],
                    "handoff_id": value["handoff_id"],
                }
            )
        state["handoff_ids"].append(value["handoff_id"])
        state["predecessor_handoff_id"] = value["handoff_id"]
        state["round_has_material_objection"] |= value["material_objection"]
        if value["authorization_expansion"]:
            state.update(status="escalated", expected_role=None, escalation_reason="authorization_expansion")
        elif not state["critical"]:
            state.update(status="complete", expected_role=None)
        elif value["role"] == "primary":
            state["expected_role"] = "skeptic"
        elif value["role"] == "skeptic":
            state["expected_role"] = "auditor"
        elif state["round_has_material_objection"] and state["revision"] >= state["revision_limit"]:
            state.update(status="escalated", expected_role=None, escalation_reason="revision_limit")
        elif state["round_has_material_objection"]:
            state["revision"] += 1
            state["expected_role"] = "primary"
            state["round_has_material_objection"] = False
        else:
            state.update(status="complete", expected_role=None)

    def resume(self, run_id: str) -> dict[str, Any]:
        self.store.preflight_bound_capacity_store()
        run = self.store.read_run(run_id)
        if run["version"] < 1 or len(run["history"]) != len(run["handoffs"]):
            raise RunIntegrityError("Triad policy transition is missing")
        evidence = {item["sha256"]: item["json"].encode("utf-8") for item in run["evidence"]}
        first_history, first_handoff = run["history"][0], run["handoffs"][0]
        if first_handoff != {"handoff_id": "triad-policy", "from_actor": "coordinator", "to_actor": "primary"}:
            raise RunIntegrityError("invalid Triad policy handoff")
        try:
            policy_value = _json_object(evidence[first_history["evidence_sha256"]])
        except (KeyError, ValueError) as error:
            raise RunIntegrityError("invalid Triad policy evidence") from error
        policy = _validate_policy(policy_value, run)

        state: dict[str, Any] = {
            "schema_version": "cops.triad-state/v1",
            "run_id": run["run_id"],
            "plan_sha256": run["plan_sha256"],
            "snapshot_sha256": run["snapshot_sha256"],
            "version": run["version"],
            "critical": policy["critical"],
            "revision_limit": policy["revision_limit"],
            "revision": 0,
            "status": "waiting",
            "expected_role": "primary",
            "predecessor_handoff_id": "triad-policy",
            "round_has_material_objection": False,
            "objection_log": [],
            "handoff_ids": ["triad-policy"],
            "escalation_reason": None,
            "execution_authorized": False,
        }
        for index, (history, handoff) in enumerate(zip(run["history"][1:], run["handoffs"][1:], strict=True), 2):
            if state["status"] != "waiting":
                raise RunIntegrityError("result follows terminal Triad state")
            try:
                value = _validate_result(_json_object(evidence[history["evidence_sha256"]]))
            except (KeyError, ValueError) as error:
                raise RunIntegrityError("invalid saved Triad result") from error
            expected = {
                "run_id": state["run_id"],
                "plan_sha256": state["plan_sha256"],
                "predecessor_handoff_id": state["predecessor_handoff_id"],
                "role": state["expected_role"],
                "revision": state["revision"],
            }
            if (
                any(value[name] != bound for name, bound in expected.items())
                or value["handoff_id"] != handoff["handoff_id"]
            ):
                raise RunIntegrityError("saved Triad result binding mismatch")
            expected_target = self._target_after(state, value)
            if handoff != {"handoff_id": value["handoff_id"], "from_actor": value["role"], "to_actor": expected_target}:
                raise RunIntegrityError("saved Triad handoff routing mismatch")
            self._apply_result(state, value)
            if index != history["version"]:
                raise RunIntegrityError("noncontiguous Triad history")
        return state
