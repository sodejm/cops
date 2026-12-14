"""Deterministic source inventory and inert packaged feature queries."""

from __future__ import annotations

import ast
import hashlib
import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from cops.catalog import ROOT

SUPPORT_STATES = frozenset({"implemented", "externally_delegated", "blocked_by_prerequisite", "unsupported"})
CATALOG_MAX_BYTES = 16 * 1024 * 1024
_PART = re.compile(r"[a-z0-9][a-z0-9-]*\Z")
_STEP = re.compile(r"(?m)^[ \t]*(\d+)[.)][ \t]+(.+)$")


class InventoryError(ValueError):
    """A stable public error that never includes caller-controlled text."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def package_path(root: Path, record: dict[str, Any]) -> Path:
    relative = Path(record.get("path", ""))
    if (
        len(relative.parts) != 3
        or relative.parts[0] != "plugins"
        or relative.parts[2] != record.get("id")
        or any(_PART.fullmatch(part) is None for part in relative.parts)
    ):
        raise InventoryError("unsafe_inventory_path")
    base = root.resolve()
    path = root / relative
    if not path.resolve().is_relative_to(base):
        raise InventoryError("unsafe_inventory_path")
    return path


def _source(path: Path, root: Path) -> tuple[str, str]:
    if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
        raise InventoryError("unsafe_inventory_path")
    with path.open("rb") as stream:
        raw = stream.read(CATALOG_MAX_BYTES + 1)
    if len(raw) > CATALOG_MAX_BYTES:
        raise InventoryError("inventory_source_limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise InventoryError("invalid_inventory_source") from error
    return text, hashlib.sha256(raw).hexdigest()


def _operation_plugin(operation: dict[str, Any], records: list[dict[str, Any]]) -> str | None:
    plugin_ids = {record["id"] for record in records}
    if operation.get("owner") in plugin_ids:
        return operation["owner"]
    if operation.get("owner") == "cops-core":
        return "cops-core"
    paths = {record["path"] + "/": record["id"] for record in records}
    matches = {
        plugin_id
        for reference in operation.get("skill_references", [])
        for prefix, plugin_id in paths.items()
        if reference.startswith(prefix)
    }
    return next(iter(matches)) if len(matches) == 1 else None


def build_features(
    root: Path, records: Iterable[dict[str, Any]], operations: Iterable[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Index declarations without treating source existence as implementation."""
    records = list(records)
    features: list[dict[str, Any]] = []
    for record in records:
        package = package_path(root, record)
        for path in sorted((package / "skills").glob("*/SKILL.md")):
            text, checksum = _source(path, root)
            relative = path.relative_to(root).as_posix()
            features.append(
                {
                    "feature_id": "skill:" + relative,
                    "plugin_id": record["id"],
                    "kind": "skill",
                    "source": relative,
                    "source_digest": checksum,
                    "headless_status": "externally_delegated",
                    "operation_ids": [],
                    "reason": "An external agent interprets this skill; its presence is not executable coverage.",
                }
            )
            for match in _STEP.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                features.append(
                    {
                        "feature_id": f"step:{relative}:{line}",
                        "plugin_id": record["id"],
                        "kind": "skill_step",
                        "source": relative,
                        "source_digest": checksum,
                        "line": line,
                        "ordinal": match.group(1),
                        "headless_status": "unsupported",
                        "operation_ids": [],
                        "reason": "This prose step has no reviewed typed-operation binding.",
                    }
                )
        for path in sorted(package.rglob("*.py")):
            local = path.relative_to(package)
            if any(part in {"vendor", "tests", "__pycache__", ".venv"} for part in local.parts):
                continue
            text, checksum = _source(path, root)
            relative = path.relative_to(root).as_posix()
            try:
                tree = ast.parse(text)
            except SyntaxError:
                features.append(
                    {
                        "feature_id": "source:" + relative,
                        "plugin_id": record["id"],
                        "kind": "unresolved_source",
                        "source": relative,
                        "source_digest": checksum,
                        "headless_status": "unsupported",
                        "operation_ids": [],
                        "reason": "Python source could not be parsed, so its declarations remain unresolved.",
                    }
                )
                continue
            commands: list[tuple[int, str | None]] = []
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "add_parser"
                ):
                    name = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else None
                    commands.append((node.lineno, name if isinstance(name, str) else None))
            if not commands and re.search(r"if\s+__name__\s*==\s*['\"]__main__['\"]", text):
                commands.append((1, "entrypoint"))
            for line, name in commands:
                features.append(
                    {
                        "feature_id": f"cli:{relative}:{line}",
                        "plugin_id": record["id"],
                        "kind": "cli" if name is not None else "dynamic_cli",
                        "source": relative,
                        "source_digest": checksum,
                        "line": line,
                        "command": name,
                        "headless_status": "unsupported",
                        "operation_ids": [],
                        "reason": (
                            "No reviewed structured binding exists for this public CLI entrypoint."
                            if name is not None
                            else "This dynamic CLI declaration requires explicit review and remains unresolved."
                        ),
                    }
                )
    for operation in operations:
        plugin_id = _operation_plugin(operation, records)
        if plugin_id is None:
            raise InventoryError("unresolved_operation_mapping")
        features.append(
            {
                "feature_id": "operation:" + operation["operation_id"],
                "plugin_id": plugin_id,
                "kind": "operation",
                "source": "cops/headless_operations.py",
                "source_digest": hashlib.sha256((root / "cops/headless_operations.py").read_bytes()).hexdigest(),
                "headless_status": "implemented",
                "operation_ids": [operation["operation_id"]],
                "operation_owner": operation["owner"],
                "reason": "Reviewed shared Python handler is exposed through the common CLI and MCP registry.",
            }
        )
    features.sort(key=lambda row: row["feature_id"])
    identifiers = [row["feature_id"] for row in features]
    if len(identifiers) != len(set(identifiers)):
        raise InventoryError("duplicate_feature")
    return features


def unresolved_declarations(features: Iterable[dict[str, Any]]) -> list[str]:
    return [row["feature_id"] for row in features if row["kind"] in {"dynamic_cli", "unresolved_source"}]


def summarize(features: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = list(features)
    return {
        "total": len(rows),
        "by_status": {state: sum(row["headless_status"] == state for row in rows) for state in sorted(SUPPORT_STATES)},
        "unresolved_declarations": len(unresolved_declarations(rows)),
    }


def _load(root: Path) -> dict[str, Any]:
    path = root / "catalog/features.json"
    if path.is_symlink():
        raise InventoryError("unsafe_inventory_path")
    try:
        with path.open("rb") as stream:
            raw = stream.read(CATALOG_MAX_BYTES + 1)
        if len(raw) > CATALOG_MAX_BYTES:
            raise InventoryError("inventory_source_limit")
        document = json.loads(raw)
    except (OSError, json.JSONDecodeError) as error:
        raise InventoryError("invalid_feature_catalog") from error
    if (
        not isinstance(document, dict)
        or document.get("schema_version") != "cops.feature-inventory/v1"
        or not isinstance(document.get("features"), list)
        or not isinstance(document.get("plugin_ids"), list)
        or not isinstance(document.get("inventory_subject_ids"), list)
        or document.get("package_feature_complete") is not False
    ):
        raise InventoryError("invalid_feature_catalog")
    return document


def query(
    *,
    root: Path = ROOT,
    plugin_id: str | None = None,
    feature_id: str | None = None,
    offset: int = 0,
    limit: int = 50,
) -> dict[str, Any]:
    """Query only persisted package data; never scan source at invocation time."""
    document = _load(Path(root))
    features = document["features"]
    if feature_id is not None:
        result = next((row for row in features if row.get("feature_id") == feature_id), None)
        if result is None:
            raise InventoryError("unknown_feature")
        return {
            "feature": result,
            "execution_authorized": False,
            "package_feature_complete": False,
        }
    if plugin_id is not None:
        if plugin_id not in document["inventory_subject_ids"]:
            raise InventoryError("unknown_package")
        features = [row for row in features if row.get("plugin_id") == plugin_id]
    offset = int(offset)
    limit = int(limit)
    return {
        "summary": summarize(features),
        "features": features[offset : offset + limit],
        "next_offset": offset + limit if offset + limit < len(features) else None,
        "execution_authorized": False,
        "package_feature_complete": False,
        "unresolved_declarations": unresolved_declarations(features),
    }


__all__ = [
    "InventoryError",
    "SUPPORT_STATES",
    "build_features",
    "package_path",
    "query",
    "summarize",
]
