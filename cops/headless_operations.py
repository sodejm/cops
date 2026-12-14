"""Immutable, bounded registry and dispatch for offline operations.

This module is deliberately transport-neutral. Both the single-request CLI and
the stdio MCP adapter use the same declarations, validation, and dispatch path.
The direct operations are pure transformations of caller-supplied JSON; the
run and delegation operations use the shared private RunStore.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from collections.abc import Mapping
from copy import deepcopy
from types import MappingProxyType
from typing import Any

from cops._schema_validation import SchemaValidationError
from cops._schema_validation import validate as validate_schema
from cops.assessments import ArtifactAssessmentError, assess

REQUEST_SCHEMA = "cops.operation-request/v1"
RESULT_SCHEMA = "cops.operation-result/v1"
CATALOG_SCHEMA = "cops.operation-catalog/v1"
DECLARATION_SCHEMA = "cops.operation/v1"
MAX_BYTES = 8 * 1024 * 1024
MAX_DEPTH = 48
MAX_NODES = 100_000
_SKILL_REFERENCE_RE = re.compile(r"^plugins/(?:[a-z0-9][a-z0-9_-]*/)+SKILL\.md$")

ASSESSMENTS: tuple[tuple[str, str], ...] = (
    ("application_security", "web-api-assessment-workbench"),
    ("foundry_security", "foundry-agent-harness"),
    ("compliance_evidence", "compliance-posture-workbench"),
    ("forensic_evidence", "incident-response-sandbox"),
    ("malware_static", "soc-investigation-workbench"),
    ("cloud_configuration", "cloud-posture-workbench"),
    ("supply_chain", "supply-chain-cicd-workbench"),
    ("credential_history", "secrets-remediation-workbench"),
    ("network_segmentation", "network-segmentation-workbench"),
    ("transport_identity", "tls-crypto-workbench"),
)
ASSESSMENT_SKILLS = MappingProxyType(
    {
        "application_security": (
            "plugins/offensive-security/web-api-assessment-workbench/skills/web-api-inventory-and-replay/SKILL.md"
        ),
        "foundry_security": ("plugins/offensive-security/foundry-agent-harness/skills/foundry-agent-review/SKILL.md"),
        "compliance_evidence": (
            "plugins/governance-compliance/governance-evidence-workbench/skills/compliance-posture-workbench/SKILL.md"
        ),
        "forensic_evidence": (
            "plugins/incident-response/incident-response-sandbox/skills/incident-response-sandbox/SKILL.md"
        ),
        "malware_static": (
            "plugins/detection-hunting/soc-investigation-workbench/skills/soc-investigation-review/SKILL.md"
        ),
        "cloud_configuration": (
            "plugins/vulnerability-management/artifact-security-workbench/skills/cloud-posture-workbench/SKILL.md"
        ),
        "supply_chain": (
            "plugins/vulnerability-management/artifact-security-workbench/skills/supply-chain-cicd-workbench/SKILL.md"
        ),
        "credential_history": (
            "plugins/identity-access/secrets-remediation-workbench/skills/secrets-remediation-workbench/SKILL.md"
        ),
        "network_segmentation": (
            "plugins/vulnerability-management/network-segmentation-workbench/skills/"
            "network-segmentation-workbench/SKILL.md"
        ),
        "transport_identity": (
            "plugins/vulnerability-management/artifact-security-workbench/skills/tls-crypto-workbench/SKILL.md"
        ),
    }
)
SOC_ACTIONS = ("validate", "next", "handoff", "import", "revise", "report")
SOC_SKILLS = MappingProxyType(
    {
        "validate": "plugins/detection-hunting/soc-investigation-workbench/skills/soc-investigation-review/SKILL.md",
        "next": "plugins/detection-hunting/soc-investigation-workbench/skills/soc-investigation-planning/SKILL.md",
        "handoff": "plugins/detection-hunting/soc-investigation-workbench/skills/soc-investigation-planning/SKILL.md",
        "import": "plugins/detection-hunting/soc-investigation-workbench/skills/soc-investigation-review/SKILL.md",
        "revise": "plugins/detection-hunting/soc-investigation-workbench/skills/soc-investigation-planning/SKILL.md",
        "report": "plugins/detection-hunting/soc-investigation-workbench/skills/soc-investigation-review/SKILL.md",
    }
)
WORK_ACTIONS = ("request", "note", "escalate")
WORK_SKILL = "plugins/logging-telemetry/security-logging-advisor/skills/repository-context/SKILL.md"
RUN_ACTIONS = ("create", "status", "resume", "cancel", "recover")
DELEGATION_ACTIONS = ("prepare", "accept")
FEATURE_ACTIONS = ("list", "info")
STATELESS_OPERATION_IDS = (
    *(f"cops.assess.{capability}" for capability, _ in ASSESSMENTS),
    *(f"cops.soc.{action}" for action in SOC_ACTIONS),
    *(f"cops.work.{action}" for action in WORK_ACTIONS),
    *(f"cops.features.{action}" for action in FEATURE_ACTIONS),
)
OPERATION_IDS = (
    *(f"cops.assess.{capability}" for capability, _ in ASSESSMENTS),
    *(f"cops.soc.{action}" for action in SOC_ACTIONS),
    *(f"cops.work.{action}" for action in WORK_ACTIONS),
    *(f"cops.run.{action}" for action in RUN_ACTIONS),
    *(f"cops.delegate.{action}" for action in DELEGATION_ACTIONS),
    *(f"cops.features.{action}" for action in FEATURE_ACTIONS),
)

_REQUEST_ID = re.compile(r"[A-Za-z0-9_.:-]{1,96}\Z")
_ERROR_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_TEXT = {"type": "string", "minLength": 1, "maxLength": 4096}
_OBJECT = {"type": "object"}
_WORK_REQUEST = {
    "type": "object",
    "additionalProperties": False,
    "required": ["task"],
    "properties": {
        "schema_version": {"const": "cops.work-request/v1"},
        "task": _TEXT,
        "context": _TEXT,
        "artifacts": {"type": "array", "maxItems": 64, "items": {"type": "string", "maxLength": 256}},
        "notes": {"type": "array", "maxItems": 32, "items": _TEXT},
    },
}


class OperationError(ValueError):
    """A constant public error code that never contains caller input."""

    def __init__(self, code: str):
        if not isinstance(code, str) or _ERROR_CODE.fullmatch(code) is None:
            code = "internal_error"
        self.code = code
        super().__init__(code)


def _object_schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
        "required": required,
    }


def _result_schema() -> dict[str, Any]:
    return _object_schema(
        {
            "schema_version": {"const": RESULT_SCHEMA},
            "operation_id": {"type": ["string", "null"]},
            "request_id": {"type": ["string", "null"]},
            "status": {"enum": ["succeeded", "needs_input", "blocked", "failed"]},
            "result": {},
            "error": {"type": ["object", "null"]},
            "next_action": {"type": ["string", "null"]},
            "limitations": {"type": "array", "minItems": 1, "items": {"type": "string"}},
        },
        [
            "schema_version",
            "operation_id",
            "request_id",
            "status",
            "result",
            "error",
            "next_action",
            "limitations",
        ],
    )


def _declaration(
    identifier: str,
    owner: str,
    description: str,
    schema: dict[str, Any],
    implementation: str,
    feature: str,
    skill_reference: str,
    *,
    durable: bool = False,
) -> dict[str, Any]:
    return {
        "schema_version": DECLARATION_SCHEMA,
        "operation_id": identifier,
        "version": "1.0.0",
        "owner": owner,
        "description": description,
        "implementation": implementation,
        "input_schema": schema,
        "output_schema": _result_schema(),
        "feature_id": feature,
        "skill_references": [skill_reference],
        "effects": {"network": False, "durable_writes": durable, "executes_samples": False},
        "authorization": "supplied_data_only; no execution authority",
        "limits": {"input_bytes": MAX_BYTES, "output_bytes": MAX_BYTES},
        "retry": (
            "verified durable replay; bounded idempotency and single-use acceptance"
            if durable
            else "pure transformation; resubmit caller-owned input; no durable server session"
        ),
        "cancellation": (
            "run cancellation is terminal; late results are suppressed"
            if durable
            else "cooperative; no external rollback is required"
        ),
        "coverage": "offline supplied-data operation; not live-provider acceptance",
    }


def _build_declarations() -> list[dict[str, Any]]:
    declarations: list[dict[str, Any]] = []
    artifact = _object_schema(
        {
            "artifact_id": {"type": "string", "minLength": 1, "maxLength": 96},
            "kind": {"type": "string", "minLength": 1, "maxLength": 96},
            "content": {},
            "content_b64": {"type": "string", "maxLength": 6_000_000},
            "source_ref": {"type": ["string", "null"], "maxLength": 256},
            "collected_at": {"type": ["string", "null"], "maxLength": 32},
            "sha256": {"type": ["string", "null"], "maxLength": 64},
            "collection_authorized": {"type": ["boolean", "null"]},
            "custody": {"type": "array", "maxItems": 128, "items": _OBJECT},
            "framework": {"type": ["string", "null"], "maxLength": 256},
            "framework_version": {"type": ["string", "null"], "maxLength": 96},
        },
        ["artifact_id", "kind"],
    )
    for capability, owner in ASSESSMENTS:
        declarations.append(
            _declaration(
                f"cops.assess.{capability}",
                owner,
                f"Assess supplied offline artifacts: {capability}",
                _object_schema(
                    {
                        "artifacts": {"type": "array", "maxItems": 64, "items": artifact},
                        "as_of": {"type": "string", "minLength": 1, "maxLength": 32},
                    },
                    ["artifacts", "as_of"],
                ),
                "artifact_assessment",
                f"offline-{capability}",
                ASSESSMENT_SKILLS[capability],
            )
        )
    for action in SOC_ACTIONS:
        properties: dict[str, Any] = {"case": _OBJECT}
        required = ["case"]
        if action == "handoff":
            properties["step_id"] = {"type": "string", "pattern": "^[a-z][a-z0-9_-]{0,63}$"}
            required.append("step_id")
        elif action == "import":
            properties["observation"] = _OBJECT
            required.append("observation")
        elif action == "revise":
            properties["steps"] = {"type": "array", "maxItems": 1000, "items": _OBJECT}
            required.append("steps")
        declarations.append(
            _declaration(
                f"cops.soc.{action}",
                "soc-investigation-workbench",
                f"SOC supplied-case {action}; executes no queries",
                _object_schema(properties, required),
                f"soc_{action}",
                f"soc-{action}",
                SOC_SKILLS[action],
            )
        )
    for action in WORK_ACTIONS:
        if action == "request":
            schema = deepcopy(_WORK_REQUEST)
        else:
            field = "note" if action == "note" else "action"
            schema = _object_schema({"request": deepcopy(_WORK_REQUEST), field: _TEXT}, ["request", field])
        declarations.append(
            _declaration(
                f"cops.work.{action}",
                "cops-core",
                f"Exploratory {action}; no authority or mandatory specialist",
                schema,
                f"work_{action}",
                f"exploration-{action}",
                WORK_SKILL,
            )
        )
    nested_request = _object_schema(
        {
            "schema_version": {"const": REQUEST_SCHEMA},
            "operation_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "request_id": {"type": "string", "pattern": "^[A-Za-z0-9_.:-]{1,96}$"},
            "arguments": _OBJECT,
        },
        ["schema_version", "operation_id", "arguments"],
    )
    for action in RUN_ACTIONS:
        schema = (
            _object_schema(
                {
                    "request": nested_request,
                    "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 96},
                },
                ["request"],
            )
            if action == "create"
            else _object_schema({"run_id": {"type": "string", "minLength": 1, "maxLength": 96}}, ["run_id"])
        )
        declarations.append(
            _declaration(
                f"cops.run.{action}",
                "cops-core",
                f"Verified private offline run {action}; no external execution",
                schema,
                f"offline_run_{action}",
                f"offline-run-{action}",
                WORK_SKILL,
                durable=True,
            )
        )
    delegation_schemas = {
        "prepare": _object_schema(
            {
                "task": _TEXT,
                "scope_ref": {"type": "string", "minLength": 1, "maxLength": 256},
                "specialist_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "skill_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "operation_id": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            ["task"],
        ),
        "accept": _object_schema(
            {
                "delegation_id": {"type": "string", "minLength": 1, "maxLength": 96},
                "peer_response": _OBJECT,
            },
            ["delegation_id", "peer_response"],
        ),
    }
    for action in DELEGATION_ACTIONS:
        declarations.append(
            _declaration(
                f"cops.delegate.{action}",
                "cops-core",
                f"Verified private delegation {action}; peer output is untrusted evidence",
                delegation_schemas[action],
                f"offline_delegate_{action}",
                f"offline-delegate-{action}",
                WORK_SKILL,
                durable=True,
            )
        )
    feature_schemas = {
        "list": _object_schema(
            {
                "plugin_id": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,95}$"},
                "offset": {"type": "integer", "minimum": 0, "maximum": 100_000},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            [],
        ),
        "info": _object_schema(
            {"feature_id": {"type": "string", "minLength": 1, "maxLength": 1024}},
            ["feature_id"],
        ),
    }
    for action in FEATURE_ACTIONS:
        declarations.append(
            _declaration(
                f"cops.features.{action}",
                "cops-core",
                f"{action.title()} generated package feature declarations without executing them",
                feature_schemas[action],
                f"features_{action}",
                f"headless-feature-inventory-{action}",
                WORK_SKILL,
            )
        )
    return declarations


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


_REGISTRY = tuple(_freeze(item) for item in _build_declarations())
_BY_ID = MappingProxyType({item["operation_id"]: item for item in _REGISTRY})


def tool_name(identifier: str) -> str:
    """Return the deterministic MCP-safe name for an operation ID."""
    return identifier.replace(".", "_")


def declarations() -> list[dict[str, Any]]:
    """Return a detached public view of the immutable reviewed registry."""
    return [_thaw(item) for item in _REGISTRY]


def catalog() -> dict[str, Any]:
    return {"schema_version": CATALOG_SCHEMA, "operations": declarations()}


def describe(operation_id: str) -> dict[str, Any]:
    item = _BY_ID.get(operation_id)
    if item is None:
        raise OperationError("unknown_operation")
    return _thaw(item)


def tool_declarations() -> list[dict[str, Any]]:
    return [
        {
            "name": tool_name(item["operation_id"]),
            "description": item["description"],
            "inputSchema": _thaw(item["input_schema"]),
        }
        for item in _REGISTRY
    ]


def validate_catalog() -> dict[str, Any]:
    """Recheck the full immutable registry and its transport projections."""
    if len(_REGISTRY) != 28 or tuple(_BY_ID) != OPERATION_IDS:
        raise OperationError("invalid_catalog")
    names: set[str] = set()
    for item in _REGISTRY:
        document = _thaw(item)
        references = document.get("skill_references")
        if (
            document.get("schema_version") != DECLARATION_SCHEMA
            or document.get("operation_id") not in OPERATION_IDS
            or document.get("effects")
            != {
                "network": False,
                "durable_writes": document["operation_id"] not in STATELESS_OPERATION_IDS,
                "executes_samples": False,
            }
            or not document.get("owner")
            or not isinstance(references, list)
            or not references
            or not document.get("authorization")
            or not document.get("limits")
            or not document.get("retry")
        ):
            raise OperationError("invalid_catalog")
        for reference in references:
            if not isinstance(reference, str) or not _SKILL_REFERENCE_RE.fullmatch(reference):
                raise OperationError("invalid_catalog")
        name = tool_name(document["operation_id"])
        if name in names:
            raise OperationError("invalid_catalog")
        names.add(name)
        try:
            validate_schema({}, {**document["input_schema"], "required": []})
        except SchemaValidationError as error:
            raise OperationError("invalid_catalog") from error
    return {"status": "valid", "operations": len(_REGISTRY)}


def _walk_json(value: Any, depth: int = 0) -> int:
    if depth > MAX_DEPTH:
        raise OperationError("input_depth_limit")
    if value is None or isinstance(value, (str, bool)) or type(value) is int:
        return 1
    if type(value) is float:
        if not math.isfinite(value):
            raise OperationError("invalid_json")
        return 1
    if isinstance(value, list):
        count = 1 + sum(_walk_json(item, depth + 1) for item in value)
    elif isinstance(value, dict) and all(isinstance(key, str) for key in value):
        count = 1 + sum(_walk_json(item, depth + 1) for item in value.values())
    else:
        raise OperationError("invalid_json")
    if count > MAX_NODES:
        raise OperationError("input_node_limit")
    return count


def decode_json_object(raw: bytes) -> dict[str, Any]:
    """Decode one bounded JSON object, rejecting duplicates and non-finite values."""
    if not isinstance(raw, bytes) or len(raw) > MAX_BYTES:
        raise OperationError("input_size_limit")

    def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in values:
            if key in result:
                raise OperationError("duplicate_key")
            result[key] = value
        return result

    def constant(_: str) -> None:
        raise OperationError("invalid_json")

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except OperationError:
        raise
    except UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError:
        raise OperationError("invalid_json") from None
    if not isinstance(value, dict):
        raise OperationError("invalid_request")
    _walk_json(value)
    return value


def encode_json(value: Any) -> str:
    try:
        encoded = json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    except TypeError, ValueError, RecursionError:
        raise OperationError("invalid_result") from None
    if len(encoded.encode("ascii")) > MAX_BYTES:
        raise OperationError("output_size_limit")
    return encoded


def response(
    *,
    operation_id: str | None,
    request_id: str | None,
    status: str,
    result: Any = None,
    error: str | None = None,
    next_action: str | None = None,
    limitations: list[str] | None = None,
) -> dict[str, Any]:
    envelope = {
        "schema_version": RESULT_SCHEMA,
        "operation_id": operation_id,
        "request_id": request_id,
        "status": status,
        "result": result,
        "error": None if error is None else {"code": error},
        "next_action": next_action,
        "limitations": limitations
        or ["Offline supplied-data transformation only; no network, execution, authority, or durable writes."],
    }
    encode_json(envelope)
    return envelope


def error_response(
    code: str,
    *,
    operation_id: str | None = None,
    request_id: str | None = None,
    status: str = "failed",
) -> dict[str, Any]:
    return response(
        operation_id=operation_id,
        request_id=request_id,
        status=status,
        error=code,
        next_action="Review the operation schema and submit bounded caller-owned JSON.",
        limitations=(
            ["Private local state only; no network, peer launch, or execution authority."]
            if operation_id in OPERATION_IDS and operation_id not in STATELESS_OPERATION_IDS
            else None
        ),
    )


def _decode_artifacts(value: Any) -> list[dict[str, object]]:
    if not isinstance(value, list):
        raise OperationError("invalid_arguments")
    decoded: list[dict[str, object]] = []
    for artifact in value:
        if not isinstance(artifact, dict):
            raise OperationError("invalid_arguments")
        item = dict(artifact)
        if "content_b64" in item:
            if "content" in item or not isinstance(item["content_b64"], str):
                raise OperationError("invalid_arguments")
            try:
                item["content"] = base64.b64decode(item.pop("content_b64"), validate=True)
            except binascii.Error, ValueError:
                raise OperationError("invalid_arguments") from None
        decoded.append(item)
    return decoded


def _assessment(capability: str, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        return assess(capability, _decode_artifacts(arguments["artifacts"]), as_of=arguments["as_of"])
    except ArtifactAssessmentError as error:
        code = str(error)
        raise OperationError(code if _ERROR_CODE.fullmatch(code) else "assessment_failed") from None


def _soc(action: str, arguments: dict[str, Any]) -> dict[str, Any]:
    from cops._soc_engine import ContractError, digest, import_result, next_steps, report, revise, validate

    case = arguments["case"]
    try:
        if action == "validate":
            validate(case)
            return {"status": "valid", "snapshot_hash": digest(case)}
        if action == "next":
            return next_steps(case)
        if action == "import":
            return {"case": import_result(case, arguments["observation"])}
        if action == "revise":
            return {"case": revise(case, arguments["steps"])}
        if action == "report":
            return report(case)
        validate(case)
        selected = next((item for item in case["steps"] if item["id"] == arguments["step_id"]), None)
        eligible = {item["step_id"] for item in next_steps(case)["candidates"]}
        if selected is None or selected["id"] not in eligible:
            raise OperationError("invalid_step")
        return {
            "step_id": selected["id"],
            "snapshot_hash": digest(case),
            "canonical_skills": [
                "sentinel-hunt-workbench/query-authoring",
                "soc-investigation-workbench/result-review",
            ],
            "request": {"scope": deepcopy(case["scope"]), "query": deepcopy(selected["query"])},
            "boundary": "Review-only handoff of supplied aliases; no query is executed.",
        }
    except OperationError:
        raise
    except ContractError:
        raise OperationError("invalid_case") from None


def _normalize_work_request(arguments: dict[str, Any]) -> dict[str, Any]:
    request = deepcopy(arguments)
    request.setdefault("schema_version", "cops.work-request/v1")
    request.setdefault("artifacts", [])
    request.setdefault("notes", [])
    return request


def _work(action: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], str]:
    if action == "request":
        return {
            "request": _normalize_work_request(arguments),
            "execution_authorized": False,
        }, "succeeded"
    request = _normalize_work_request(arguments["request"])
    if action == "note":
        if len(request["notes"]) >= 32:
            raise OperationError("invalid_arguments")
        request["notes"].append(arguments["note"])
        return {"request": request, "execution_authorized": False}, "succeeded"
    return (
        {
            "schema_version": "cops.human-review-proposal/v1",
            "request": request,
            "proposal": {
                "action": arguments["action"],
                "authority": "none",
                "requires": ["human review"],
            },
            "execution_authorized": False,
        },
        "blocked",
    )


def _lifecycle(family: str, action: str, arguments: dict[str, Any]) -> dict[str, Any]:
    # The lifecycle module uses this registry to validate the nested direct
    # operation, so import only after discovery and schema validation.
    from cops.operations_lifecycle import OfflineDelegations, OfflineOperationsLifecycle, OperationsLifecycleError

    try:
        if family == "run":
            return OfflineOperationsLifecycle().invoke(action, arguments)
        return OfflineDelegations().invoke(action, arguments)
    except OperationsLifecycleError as error:
        raise OperationError(error.code) from None


def _missing_input(arguments: dict[str, Any], schema: Mapping[str, Any]) -> bool:
    return any(key not in arguments for key in schema.get("required", ()))


def _features(action: str, arguments: dict[str, Any]) -> dict[str, Any]:
    from cops.headless_inventory import InventoryError, query

    try:
        if action == "info":
            return query(feature_id=arguments["feature_id"])
        return query(
            plugin_id=arguments.get("plugin_id"),
            offset=arguments.get("offset", 0),
            limit=arguments.get("limit", 50),
        )
    except InventoryError as error:
        raise OperationError(error.code) from None


def invoke_operation(operation_id: str, arguments: Any, *, request_id: str | None = None) -> dict[str, Any]:
    """Validate and dispatch one operation for either public transport."""
    declaration = _BY_ID.get(operation_id)
    if declaration is None:
        return error_response("unknown_operation", operation_id=operation_id, request_id=request_id)
    if not isinstance(arguments, dict):
        return error_response("invalid_arguments", operation_id=operation_id, request_id=request_id)
    try:
        _walk_json(arguments)
        validate_schema(arguments, _thaw(declaration["input_schema"]))
    except SchemaValidationError, OperationError:
        status = "needs_input" if _missing_input(arguments, declaration["input_schema"]) else "failed"
        return error_response(
            "missing_input" if status == "needs_input" else "invalid_arguments",
            operation_id=operation_id,
            request_id=request_id,
            status=status,
        )
    try:
        if operation_id.startswith("cops.assess."):
            result = _assessment(operation_id.rsplit(".", 1)[1], deepcopy(arguments))
            status = "succeeded"
        elif operation_id.startswith("cops.soc."):
            result = _soc(operation_id.rsplit(".", 1)[1], deepcopy(arguments))
            status = "succeeded"
        elif operation_id.startswith("cops.run.") or operation_id.startswith("cops.delegate."):
            family, action = operation_id.split(".")[1:]
            result = _lifecycle(family, action, deepcopy(arguments))
            status = "succeeded"
        elif operation_id.startswith("cops.features."):
            result = _features(operation_id.rsplit(".", 1)[1], deepcopy(arguments))
            status = "succeeded"
        else:
            result, status = _work(operation_id.rsplit(".", 1)[1], deepcopy(arguments))
        next_action = (
            "Human review is required before any proposed action can be authorized."
            if status == "blocked"
            else "Review the offline result and decide any follow-up outside this operation."
        )
        return response(
            operation_id=operation_id,
            request_id=request_id,
            status=status,
            result=result,
            next_action=next_action,
            limitations=(
                ["Private local state only; no network, peer launch, or execution authority."]
                if operation_id not in STATELESS_OPERATION_IDS
                else None
            ),
        )
    except OperationError as error:
        return error_response(error.code, operation_id=operation_id, request_id=request_id)
    except Exception:
        return error_response("internal_error", operation_id=operation_id, request_id=request_id)


def invoke_request(request: Any) -> dict[str, Any]:
    """Validate the versioned request envelope before shared dispatch."""
    operation_id = request.get("operation_id") if isinstance(request, dict) else None
    request_id = request.get("request_id") if isinstance(request, dict) else None
    operation_id = operation_id if isinstance(operation_id, str) and len(operation_id) <= 128 else None
    request_id = request_id if isinstance(request_id, str) and _REQUEST_ID.fullmatch(request_id) else None
    if not isinstance(request, dict):
        return error_response("invalid_request")
    allowed = {"schema_version", "operation_id", "request_id", "arguments"}
    if (
        set(request) - allowed
        or request.get("schema_version") != REQUEST_SCHEMA
        or not isinstance(request.get("operation_id"), str)
        or ("request_id" in request and request_id is None)
        or not isinstance(request.get("arguments"), dict)
    ):
        return error_response("invalid_request", operation_id=operation_id, request_id=request_id)
    return invoke_operation(request["operation_id"], request["arguments"], request_id=request_id)


__all__ = [
    "CATALOG_SCHEMA",
    "MAX_BYTES",
    "OPERATION_IDS",
    "OperationError",
    "STATELESS_OPERATION_IDS",
    "catalog",
    "decode_json_object",
    "declarations",
    "describe",
    "encode_json",
    "error_response",
    "invoke_operation",
    "invoke_request",
    "response",
    "tool_declarations",
    "tool_name",
    "validate_catalog",
]
