"""Operator-only migration into the checkout-wide shared capacity pool."""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cops.operations_lifecycle import _default_state_dir
from cops.orchestration_store import RunConflict, RunIntegrityError, RunStore, RunStoreError

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_MAX_INVENTORY_BYTES = 1024 * 1024
_MAX_INVENTORY_ENTRIES = 256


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
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise ValueError("--inventory-file is unavailable") from error
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_mode & 0o022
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
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            or remaining == 0
        ):
            raise ValueError("--inventory-file changed while it was read")
    finally:
        os.close(fd)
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
        if not inventory and preview.get("state") in {"absent", "ready"}:
            return {
                **preview,
                "applied": False,
                "next_action": {
                    "description": "no legacy migration is required; start or restart normal COPS writers"
                },
            }
        next_arguments = [
            "python3",
            "-m",
            "cops",
            "state",
            "migrate-capacity",
        ]
        if inventory_file is not None:
            next_arguments.extend(("--inventory-file", os.fspath(inventory_file)))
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
        raise ValueError("--apply must equal the current inventory digest")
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


if __name__ == "__main__":  # pragma: no cover - use the package CLI
    raise SystemExit("use python3 -m cops state migrate-capacity")
