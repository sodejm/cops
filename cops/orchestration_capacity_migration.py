"""Operator-only migration into the checkout-wide shared capacity pool."""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cops.evidence.filesystem import SecureDirectoryError, open_directory_no_symlinks
from cops.operations_lifecycle import _default_state_dir
from cops.orchestration_store import RunConflict, RunIntegrityError, RunStore, RunStoreError

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_MAX_INVENTORY_BYTES = 1024 * 1024
_MAX_INVENTORY_ENTRIES = 256
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


class _InventoryChanged(ValueError):
    """Signal that an operator must review a newly canonicalized inventory."""

    def __init__(self, current_digest: str | None, inventory_file: Path | None) -> None:
        super().__init__("the capacity migration inventory changed")
        self.current_digest = current_digest
        self.inventory_file = inventory_file


class _PendingPlanChanged(ValueError):
    """Signal that pending intents must be previewed and reviewed again."""

    def __init__(self, current_digest: str | None, capacity_scope: Path, before: str) -> None:
        super().__init__("the pending-intent reconciliation plan changed")
        self.current_digest = current_digest
        self.capacity_scope = capacity_scope
        self.before = before


def _pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("inventory contains duplicate keys")
        result[key] = value
    return result


def _bad_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def _read_inventory(path: Path | None) -> list[Mapping[str, object]] | None:
    if path is None:
        return None
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("--inventory-file must be an absolute path without parent traversal")
    parent_fd = fd = -1
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        parent_fd = open_directory_no_symlinks(path.parent)
        fd = os.open(path.name, flags, dir_fd=parent_fd)
    except (OSError, SecureDirectoryError) as error:
        if fd >= 0:
            os.close(fd)
        if parent_fd >= 0:
            os.close(parent_fd)
        raise ValueError("--inventory-file is unavailable") from error
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.geteuid()
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_nlink != 1
            or before.st_size > _MAX_INVENTORY_BYTES
        ):
            raise ValueError("--inventory-file must be a bounded, private regular file")
        chunks: list[bytes] = []
        remaining = _MAX_INVENTORY_BYTES + 1
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(fd)
        if (
            (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
                before.st_mode,
                before.st_uid,
                before.st_nlink,
            )
            != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
                after.st_mode,
                after.st_uid,
                after.st_nlink,
            )
            or remaining == 0
        ):
            raise ValueError("--inventory-file changed while it was read")
    finally:
        os.close(fd)
        os.close(parent_fd)
    try:
        value = json.loads(
            b"".join(chunks).decode("utf-8", "strict"),
            object_pairs_hook=_pairs_no_duplicates,
            parse_constant=_bad_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("--inventory-file must contain valid UTF-8 JSON") from error
    if not isinstance(value, list) or len(value) > _MAX_INVENTORY_ENTRIES:
        raise ValueError("--inventory-file must contain a bounded JSON array")
    if any(not isinstance(entry, dict) for entry in value):
        raise ValueError("--inventory-file entries must be JSON objects")
    return value


def _default_capacity_paths() -> tuple[Path, tuple[Path, ...]]:
    """Resolve known installation roots without creating or opening them."""

    capacity_root = _default_state_dir()
    return capacity_root, (capacity_root, capacity_root / "offline", capacity_root.parent / "cops-triad")


def _preview_arguments(inventory_file: Path | None) -> list[str]:
    arguments = ["python3", "-m", "cops", "state", "migrate-capacity"]
    if inventory_file is not None:
        arguments.extend(("--inventory-file", os.fspath(inventory_file)))
    return arguments


def _before(value: str) -> tuple[str, int]:
    if not isinstance(value, str) or not value:
        raise ValueError("--before must be an RFC3339 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("--before must be an RFC3339 timestamp") from error
    if parsed.tzinfo is None:
        raise ValueError("--before must include a timezone")
    utc = parsed.astimezone(UTC)
    offset = utc - _EPOCH
    before_ns = ((offset.days * 86_400 + offset.seconds) * 1_000_000_000) + offset.microseconds * 1_000
    return utc.isoformat().replace("+00:00", "Z"), before_ns


def _reconcile_preview_arguments(capacity_scope: Path, before: str) -> list[str]:
    return [
        "python3",
        "-m",
        "cops",
        "state",
        "reconcile-capacity",
        "--capacity-scope",
        os.fspath(capacity_scope),
        "--before",
        before,
    ]


def migrate_capacity(
    inventory_file: Path | None,
    apply_digest: str | None,
    *,
    confirm_quiesced: bool,
    inventory_complete: bool,
) -> dict[str, Any]:
    if apply_digest is None and (confirm_quiesced or inventory_complete):
        raise ValueError("attestations are valid only with --apply")
    if apply_digest is not None:
        if _DIGEST.fullmatch(apply_digest) is None:
            raise ValueError("--apply must be a SHA-256 inventory digest")
        if not confirm_quiesced or not inventory_complete:
            raise ValueError("--apply requires both operator attestations")

    capacity_root, default_roots = _default_capacity_paths()
    supplied_inventory = _read_inventory(inventory_file)
    preview = RunStore.capacity_migration_status(capacity_root, default_roots, supplied_inventory)
    inventory = preview.get("inventory")
    digest = preview.get("inventory_digest")
    if not isinstance(inventory, Sequence) or isinstance(inventory, (str, bytes)):
        raise RunIntegrityError("capacity migration preview omitted its inventory")
    if digest is not None and (not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None):
        raise RunIntegrityError("capacity migration preview omitted its digest")

    if apply_digest is None:
        if digest is None:
            return {
                **preview,
                "applied": False,
                "next_action": {
                    "description": (
                        "add explicit checkout_root and capacity_scope values for every missing legacy store, "
                        "then preview again"
                    )
                },
            }
        if not inventory and preview.get("state") == "ready":
            return {
                **preview,
                "applied": False,
                "next_action": {
                    "description": "capacity initialization is complete; start or restart normal COPS writers"
                },
            }
        if not inventory and supplied_inventory is None:
            return {
                **preview,
                "applied": False,
                "next_action": {
                    "description": (
                        "known default roots are empty, but historical custom roots cannot be discovered; "
                        "review them and provide a private inventory file containing [] only when none exist"
                    )
                },
            }
        next_arguments = _preview_arguments(inventory_file)
        next_arguments.extend(
            (
                "--apply",
                digest,
                "--confirm-quiesced",
                "--inventory-complete",
            )
        )
        return {
            **preview,
            "applied": False,
            "next_action": {
                "description": "stop every writer, verify the displayed inventory is complete, then apply",
                "arguments": next_arguments,
            },
        }

    if digest is None or apply_digest != digest:
        raise _InventoryChanged(digest, inventory_file)
    result = RunStore.migrate_shared_capacity(
        capacity_root,
        default_roots,
        inventory,
        apply_digest,
        quiesced=confirm_quiesced,
        inventory_complete=inventory_complete,
    )
    return {**result, "applied": True, "next_action": {"description": "restart normal COPS writers"}}


def command_migrate_capacity(
    inventory_file: Path | None,
    apply_digest: str | None,
    *,
    confirm_quiesced: bool,
    inventory_complete: bool,
) -> int:
    try:
        result = migrate_capacity(
            inventory_file,
            apply_digest,
            confirm_quiesced=confirm_quiesced,
            inventory_complete=inventory_complete,
        )
    except _InventoryChanged as error:
        detail: dict[str, Any] = {
            "code": "inventory_changed",
            "next_action": {
                "description": "rerun preview and review the current inventory before applying",
                "arguments": _preview_arguments(error.inventory_file),
            },
        }
        if error.current_digest is not None:
            detail["current_inventory_digest"] = error.current_digest
        print(json.dumps({"ok": False, "error": detail}, sort_keys=True, allow_nan=False))
        return 1
    except RunConflict:
        code = "conflict"
    except RunIntegrityError:
        code = "integrity_error"
    except RunStoreError:
        code = "storage_unavailable"
    except (OSError, ValueError):
        code = "invalid_capacity_migration_request"
    else:
        print(json.dumps({"ok": True, "result": result}, sort_keys=True, allow_nan=False))
        return 0
    print(json.dumps({"ok": False, "error": {"code": code}}, sort_keys=True))
    return 1


def reconcile_capacity(
    capacity_scope: Path,
    before: str,
    apply_digest: str | None,
    *,
    confirm_quiesced: bool,
) -> dict[str, Any]:
    if apply_digest is None and confirm_quiesced:
        raise ValueError("--confirm-quiesced is valid only with --apply")
    if apply_digest is not None:
        if _DIGEST.fullmatch(apply_digest) is None:
            raise ValueError("--apply must be a SHA-256 plan digest")
        if not confirm_quiesced:
            raise ValueError("--apply requires --confirm-quiesced")
    if not capacity_scope.is_absolute() or ".." in capacity_scope.parts:
        raise ValueError("--capacity-scope must be an absolute path without parent traversal")
    canonical_before, before_ns = _before(before)
    capacity_root, _default_roots = _default_capacity_paths()
    preview = RunStore.capacity_pending_status(capacity_root, capacity_scope, before_ns=before_ns)
    state = preview.get("state")
    pending = preview.get("pending")
    digest = preview.get("plan_digest")
    if preview.get("schema_version") != "cops.capacity-pending/v1" or preview.get("before_ns") != before_ns:
        raise RunIntegrityError("capacity reconciliation preview binding is invalid")
    if state not in {"empty", "actionable"}:
        raise RunIntegrityError("capacity reconciliation preview omitted its state")
    if not isinstance(pending, Sequence) or isinstance(pending, (str, bytes)):
        raise RunIntegrityError("capacity reconciliation preview omitted pending intents")
    if digest is not None and (not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None):
        raise RunIntegrityError("capacity reconciliation preview omitted its digest")
    if (state == "empty" and (pending or digest is not None)) or (
        state == "actionable" and (not pending or digest is None)
    ):
        raise RunIntegrityError("capacity reconciliation preview is inconsistent")

    if apply_digest is None:
        if state == "empty":
            return {
                **preview,
                "before": canonical_before,
                "applied": False,
                "next_action": {"description": "no old pending capacity intents require reconciliation"},
            }
        arguments = _reconcile_preview_arguments(capacity_scope, canonical_before)
        arguments.extend(("--apply", digest, "--confirm-quiesced"))
        return {
            **preview,
            "before": canonical_before,
            "applied": False,
            "next_action": {
                "description": (
                    "stop every writer for this capacity scope, review every pending classification, then apply"
                ),
                "arguments": arguments,
            },
        }

    if digest is None or apply_digest != digest:
        raise _PendingPlanChanged(digest, capacity_scope, canonical_before)
    result = RunStore.reconcile_shared_capacity_pending(
        capacity_root,
        capacity_scope,
        apply_digest,
        before_ns=before_ns,
        quiesced=confirm_quiesced,
    )
    return {
        **result,
        "before": canonical_before,
        "applied": True,
        "next_action": {"description": "restart normal COPS writers for this capacity scope"},
    }


def command_reconcile_capacity(
    capacity_scope: Path,
    before: str,
    apply_digest: str | None,
    *,
    confirm_quiesced: bool,
) -> int:
    try:
        result = reconcile_capacity(
            capacity_scope,
            before,
            apply_digest,
            confirm_quiesced=confirm_quiesced,
        )
    except _PendingPlanChanged as error:
        detail: dict[str, Any] = {
            "code": "pending_plan_changed",
            "next_action": {
                "description": "rerun preview and review the current pending-intent plan before applying",
                "arguments": _reconcile_preview_arguments(error.capacity_scope, error.before),
            },
        }
        if error.current_digest is not None:
            detail["current_plan_digest"] = error.current_digest
        print(json.dumps({"ok": False, "error": detail}, sort_keys=True, allow_nan=False))
        return 1
    except RunConflict as error:
        if error.code == "pending_plan_changed":
            canonical_before, _before_ns = _before(before)
            detail = {
                "code": "pending_plan_changed",
                "next_action": {
                    "description": "rerun preview and review the current pending-intent plan before applying",
                    "arguments": _reconcile_preview_arguments(capacity_scope, canonical_before),
                },
            }
            print(json.dumps({"ok": False, "error": detail}, sort_keys=True, allow_nan=False))
            return 1
        code = "conflict"
    except RunIntegrityError:
        code = "integrity_error"
    except RunStoreError:
        code = "storage_unavailable"
    except (OSError, ValueError):
        code = "invalid_capacity_reconciliation_request"
    else:
        print(json.dumps({"ok": True, "result": result}, sort_keys=True, allow_nan=False))
        return 0
    print(json.dumps({"ok": False, "error": {"code": code}}, sort_keys=True))
    return 1


if __name__ == "__main__":  # pragma: no cover - use the package CLI
    raise SystemExit("use python3 -m cops state migrate-capacity")
