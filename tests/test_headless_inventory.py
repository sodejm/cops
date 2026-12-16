"""Acceptance for the reviewed, inert headless feature inventory."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CATALOG = json.loads((ROOT / "catalog/plugins.json").read_text(encoding="utf-8"))
PLUGIN_IDS = tuple(plugin["id"] for plugin in CATALOG["plugins"])
STATUSES = {
    "implemented",
    "externally_delegated",
    "blocked_by_prerequisite",
    "unsupported",
}


@pytest.fixture
def operator(tmp_path: Path) -> dict:
    checkout = tmp_path / "foreign-caller"
    state = tmp_path / "state"
    checkout.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    sentinel = checkout / "caller-owned.txt"
    sentinel.write_text("unchanged\n", encoding="utf-8")
    return {
        "checkout": checkout,
        "state": state,
        "sentinel": sentinel,
        "env": {
            **os.environ,
            "PYTHONPATH": str(ROOT),
            "PYTHONDONTWRITEBYTECODE": "1",
            "XDG_STATE_HOME": str(state),
        },
        "python": sys.executable,
    }


def _invoke(operator: dict, operation_id: str, arguments: dict, request_id: str) -> dict:
    request = {
        "schema_version": "cops.operation-request/v1",
        "operation_id": operation_id,
        "request_id": request_id,
        "arguments": arguments,
    }
    process = subprocess.run(
        [operator["python"], "-B", "-m", "cops", "tools", "invoke", "--request", "-"],
        input=json.dumps(request, separators=(",", ":")),
        text=True,
        capture_output=True,
        cwd=operator["checkout"],
        env=operator["env"],
        timeout=30,
        check=False,
    )
    assert len(process.stdout.splitlines()) == 1, (process.returncode, process.stdout, process.stderr)
    envelope = json.loads(process.stdout)
    assert process.returncode == (0 if envelope["status"] == "succeeded" else 2), envelope
    assert envelope["operation_id"] == operation_id
    assert "Traceback" not in process.stdout + process.stderr
    assert str(ROOT) not in process.stdout + process.stderr
    return envelope


def _succeeded(envelope: dict) -> dict:
    assert envelope["status"] == "succeeded", envelope
    assert envelope["error"] is None
    assert isinstance(envelope["result"], dict)
    return envelope["result"]


def _snapshot(operator: dict) -> tuple[str, tuple[Path, ...], tuple[Path, ...]]:
    return (
        operator["sentinel"].read_text(encoding="utf-8"),
        tuple(sorted(path.relative_to(operator["checkout"]) for path in operator["checkout"].rglob("*"))),
        tuple(sorted(path.relative_to(operator["state"]) for path in operator["state"].rglob("*"))),
    )


def _all_features(operator: dict, *, limit: int = 37) -> tuple[list[dict], dict]:
    features: list[dict] = []
    offset = 0
    last: dict = {}
    while True:
        last = _succeeded(
            _invoke(
                operator,
                "cops.features.list",
                {"offset": offset, "limit": limit},
                f"inventory-{offset}",
            )
        )
        page = last["features"]
        assert len(page) <= limit
        features.extend(page)
        next_offset = last["next_offset"]
        if next_offset is None:
            break
        assert next_offset == offset + len(page)
        offset = next_offset
    return features, last


def test_feature_inventory_covers_exactly_the_23_catalog_packages_without_completion_claims(
    operator: dict,
) -> None:
    assert len(PLUGIN_IDS) == 23
    before = _snapshot(operator)
    features, final_page = _all_features(operator)

    assert len(features) == 278
    assert {feature["plugin_id"] for feature in features} == set(PLUGIN_IDS) | {"cops-core"}
    assert len({feature["feature_id"] for feature in features}) == len(features)
    assert {feature["headless_status"] for feature in features} <= STATUSES
    assert final_page["summary"]["total"] == 278
    assert final_page["execution_authorized"] is False
    assert final_page["package_feature_complete"] is False
    assert final_page["unresolved_declarations"]
    assert _snapshot(operator) == before


def test_dynamic_and_unresolved_declarations_remain_explicitly_unsupported(
    operator: dict,
) -> None:
    features, final_page = _all_features(operator, limit=64)
    unresolved_rows = final_page["unresolved_declarations"]
    unresolved = {row["feature_id"] if isinstance(row, dict) else row for row in unresolved_rows}
    assert unresolved
    indexed = {feature["feature_id"]: feature for feature in features}
    assert unresolved <= indexed.keys()
    for feature_id in unresolved:
        feature = indexed[feature_id]
        assert feature["headless_status"] == "unsupported"
        assert feature.get("operation_ids", []) == []
        detail = _succeeded(
            _invoke(
                operator,
                "cops.features.info",
                {"feature_id": feature_id},
                "unresolved-info",
            )
        )
        assert detail["feature"] == feature
        assert detail["execution_authorized"] is False
        assert detail["package_feature_complete"] is False


def test_generated_metadata_is_closed_current_and_truthful() -> None:
    from cops import headless_metadata

    generated = tuple(headless_metadata.generated_files(ROOT))
    assert Path("catalog/features.json") in generated
    assert Path("catalog/operations.json") in generated
    assert len(generated) == 29
    assert len(set(generated)) == len(generated)
    assert all(not path.is_absolute() and (ROOT / path).is_file() for path in generated)
    report = headless_metadata.validate_installed_metadata(ROOT)
    assert report["status"] == "valid"

    feature_catalog = json.loads((ROOT / "catalog/features.json").read_text(encoding="utf-8"))
    operation_catalog = json.loads((ROOT / "catalog/operations.json").read_text(encoding="utf-8"))
    assert feature_catalog["schema_version"] == "cops.feature-inventory/v1"
    assert feature_catalog["package_feature_complete"] is False
    assert len(feature_catalog["features"]) == 278
    assert operation_catalog["schema_version"] == "cops.operation-catalog/v1"
    assert len(operation_catalog["operations"]) == 28

    package_manifests = [
        ROOT / path for path in generated if path.name == "operations.json" and "plugins" in path.parts
    ]
    assert len(package_manifests) == 23
    assert {json.loads(path.read_text(encoding="utf-8"))["plugin_id"] for path in package_manifests} == set(PLUGIN_IDS)
    assert all(
        json.loads(path.read_text(encoding="utf-8"))["schema_version"] == "cops.package-operations/v1"
        for path in package_manifests
    )


@pytest.mark.parametrize("arguments", ({"plugin_id": "../secrets"}, {"feature_id": "/etc/passwd"}))
def test_feature_query_rejects_unknown_identifiers_without_path_disclosure(operator: dict, arguments: dict) -> None:
    operation_id = "cops.features.info" if "feature_id" in arguments else "cops.features.list"
    before = _snapshot(operator)
    envelope = _invoke(operator, operation_id, arguments, "unknown-inventory-id")
    assert envelope["status"] in {"needs_input", "failed"}
    assert envelope["error"]["code"] in {"invalid_arguments", "unknown_feature", "unknown_plugin"}
    serialized = json.dumps(envelope, separators=(",", ":"))
    assert str(ROOT) not in serialized
    assert "/etc/passwd" not in serialized
    assert "../secrets" not in serialized
    assert _snapshot(operator) == before
