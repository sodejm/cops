"""Deterministic generated metadata for the reviewed headless registry."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cops._schema_validation import SchemaValidationError
from cops._schema_validation import validate as validate_schema
from cops.catalog import ROOT
from cops.headless_inventory import (
    SUPPORT_STATES,
    build_features,
    package_path,
    summarize,
    unresolved_declarations,
)
from cops.headless_operations import (
    CATALOG_SCHEMA,
    DECLARATION_SCHEMA,
    REQUEST_SCHEMA,
    RESULT_SCHEMA,
    catalog,
    validate_catalog,
)

FEATURE_SCHEMA = "cops.feature-inventory/v1"
PACKAGE_SCHEMA = "cops.package-operations/v1"
RUN_SCHEMA = "cops.operation-run/v1"


def _object(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
        "required": required,
    }


def _schemas() -> dict[Path, dict[str, Any]]:
    request = _object(
        {
            "schema_version": {"const": REQUEST_SCHEMA},
            "operation_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "request_id": {"type": "string", "pattern": "^[A-Za-z0-9_.:-]{1,96}$"},
            "arguments": {"type": "object"},
        },
        ["schema_version", "operation_id", "arguments"],
    )
    result = _object(
        {
            "schema_version": {"const": RESULT_SCHEMA},
            "operation_id": {"type": ["string", "null"]},
            "request_id": {"type": ["string", "null"]},
            "status": {"enum": ["succeeded", "needs_input", "blocked", "failed"]},
            "result": {},
            "error": {"type": ["object", "null"]},
            "next_action": {"type": ["string", "null"]},
            "limitations": {"type": "array", "items": {"type": "string"}, "minItems": 1},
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
    operation = _object(
        {
            "schema_version": {"const": DECLARATION_SCHEMA},
            "operation_id": {
                "type": "string",
                "pattern": "^cops\\.[a-z][a-z0-9_]*(?:\\.[a-z][a-z0-9_]*)+$",
            },
            "version": {"type": "string"},
            "owner": {"type": "string", "minLength": 1},
            "description": {"type": "string", "minLength": 1},
            "implementation": {"type": "string", "minLength": 1},
            "input_schema": {"type": "object"},
            "output_schema": {"type": "object"},
            "feature_id": {"type": "string", "minLength": 1},
            "skill_references": {"type": "array", "minItems": 1, "items": {"type": "string"}},
            "effects": {"type": "object"},
            "authorization": {"type": "string", "minLength": 1},
            "limits": {"type": "object"},
            "retry": {"type": "string", "minLength": 1},
            "cancellation": {"type": "string", "minLength": 1},
            "coverage": {"type": "string", "minLength": 1},
        },
        [
            "schema_version",
            "operation_id",
            "version",
            "owner",
            "description",
            "implementation",
            "input_schema",
            "output_schema",
            "feature_id",
            "skill_references",
            "effects",
            "authorization",
            "limits",
            "retry",
            "cancellation",
            "coverage",
        ],
    )
    run = _object(
        {
            "schema_version": {"const": RUN_SCHEMA},
            "run_id": {"type": "string", "minLength": 1, "maxLength": 96},
            "operation_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "request_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "binding_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "state": {"enum": ["pending", "running", "succeeded", "failed", "cancelled"]},
            "attempt": {"type": "integer", "minimum": 0},
            "cancellation_requested": {"type": "boolean"},
            "operation_result": {"type": ["object", "null"]},
            "execution_authorized": {"const": False},
        },
        [
            "schema_version",
            "run_id",
            "operation_id",
            "request_digest",
            "binding_digest",
            "state",
            "attempt",
            "cancellation_requested",
            "operation_result",
            "execution_authorized",
        ],
    )
    return {
        Path("catalog/schemas/operation.schema.json"): operation,
        Path("catalog/schemas/operation-request.schema.json"): request,
        Path("catalog/schemas/operation-result.schema.json"): result,
        Path("catalog/schemas/operation-run.schema.json"): run,
    }


def _read_plugins(root: Path) -> list[dict[str, Any]]:
    document = json.loads((root / "catalog/plugins.json").read_text(encoding="utf-8"))
    records = document.get("plugins")
    if not isinstance(records, list) or len(records) != 23:
        raise ValueError("invalid_plugin_catalog")
    identifiers = [record.get("id") for record in records]
    if len(identifiers) != len(set(identifiers)):
        raise ValueError("invalid_plugin_catalog")
    for record in records:
        package_path(root, record)
    return records


def generated_files(root: Path = ROOT) -> dict[Path, dict[str, Any]]:
    """Return every generated document without mutating the checkout."""
    validate_catalog()
    operation_catalog = catalog()
    records = _read_plugins(root)
    features = build_features(root, records, operation_catalog["operations"])
    unresolved = unresolved_declarations(features)
    generated: dict[Path, dict[str, Any]] = {
        Path("catalog/operations.json"): operation_catalog,
        Path("catalog/features.json"): {
            "schema_version": FEATURE_SCHEMA,
            "plugin_ids": [record["id"] for record in records],
            "inventory_subject_ids": [record["id"] for record in records] + ["cops-core"],
            "features": features,
            "summary": summarize(features),
            "unresolved_declarations": unresolved,
            "package_feature_complete": False,
            "limitations": [
                "Source-indexed inventory is not a complete product-requirements denominator.",
                "Unmapped CLI declarations and prose steps are unsupported, not silently omitted.",
            ],
        },
        **_schemas(),
    }
    by_id = {item["operation_id"]: item for item in operation_catalog["operations"]}
    for record in records:
        package_features = [row for row in features if row["plugin_id"] == record["id"]]
        operation_ids = sorted({identifier for row in package_features for identifier in row["operation_ids"]})
        skills = sorted((root / record["path"] / "skills").glob("*/SKILL.md"))
        generated[Path(record["path"]) / "org.cops/operations.json"] = {
            "schema_version": PACKAGE_SCHEMA,
            "plugin_id": record["id"],
            "coverage": "operation_mapped" if operation_ids else "inventory_only",
            "package_feature_complete": False,
            "runtime": "shared COPS headless runtime; package installation alone does not provide it",
            "operations": [by_id[identifier] for identifier in operation_ids],
            "skill_references": [path.relative_to(root).as_posix() for path in skills],
            "features": package_features,
            "feature_inventory": summarize(package_features),
            "unresolved_declarations": unresolved_declarations(package_features),
            "limitations": [
                "The inventory does not infer package completion from source presence or operation mapping.",
                "No live-provider, host-installation, or laboratory readiness promotion is claimed.",
            ],
        }
    return generated


def _encoded(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def synchronize(root: Path = ROOT, *, check: bool = False) -> list[str]:
    stale: list[str] = []
    for relative, document in sorted(generated_files(root).items(), key=lambda item: item[0].as_posix()):
        path = root / relative
        content = _encoded(document)
        if path.is_file() and not path.is_symlink() and path.read_text(encoding="utf-8") == content:
            continue
        stale.append(relative.as_posix())
        if not check:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.is_symlink():
                raise ValueError("unsafe_metadata_path")
            path.write_text(content, encoding="utf-8")
    return stale


def validate_installed_metadata(root: Path = ROOT) -> dict[str, Any]:
    stale = synchronize(root, check=True)
    if stale:
        raise ValueError("stale_operation_metadata:" + ",".join(stale))
    operations = json.loads((root / "catalog/operations.json").read_text(encoding="utf-8"))
    if operations.get("schema_version") != CATALOG_SCHEMA or len(operations.get("operations", [])) != 28:
        raise ValueError("invalid_operation_metadata")
    schema = json.loads((root / "catalog/schemas/operation.schema.json").read_text(encoding="utf-8"))
    try:
        for item in operations["operations"]:
            validate_schema(item, schema)
    except SchemaValidationError as error:
        raise ValueError("invalid_operation_metadata") from error
    features = json.loads((root / "catalog/features.json").read_text(encoding="utf-8"))
    if features.get("package_feature_complete") is not False:
        raise ValueError("invalid_feature_completion")
    if any(row.get("headless_status") not in SUPPORT_STATES for row in features.get("features", [])):
        raise ValueError("invalid_feature_status")
    return {
        "status": "valid",
        "operations": 28,
        "plugins": len(features["plugin_ids"]),
        "features": features["summary"],
        "package_feature_complete": False,
    }


__all__ = ["generated_files", "synchronize", "validate_installed_metadata"]
