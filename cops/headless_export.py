"""Export a deterministic, self-verifying standalone COPS operator bundle."""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.metadata
import json
import os
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .package_graph import GraphFile, PackageGraphError, source_package_files

_SCHEMA_VERSION = "cops.headless-bundle/v1"
_MANIFEST_NAME = "bundle-manifest.json"
_LAUNCHER_NAME = "cops_headless.py"
_MAX_FILE_BYTES = 16 * 1024 * 1024
_MAX_FILES = 2_000
_PACKAGE_ROOT = Path(__file__).resolve().parent
_SOURCE_ROOT = _PACKAGE_ROOT.parent
_POSIX_MODE_BITS = os.name != "nt"

_LAUNCHER = rb'''#!/usr/bin/env python3
"""Verified entry point for an exported COPS headless bundle."""

from __future__ import annotations

import sys

# Python may otherwise load modules from PYTHONPATH before this launcher can
# verify the bundle. Refuse a non-isolated interpreter before any other import.
if not sys.flags.isolated:
    raise SystemExit("run the bundle with python -I")

# With -I, Python omits the script directory and PYTHONPATH from sys.path.
# Retain interpreter-managed paths for portable and embedded installations.

import hashlib
import json
import os
import stat
from pathlib import Path, PurePosixPath

SCHEMA_VERSION = "cops.headless-bundle/v1"
MANIFEST_NAME = "bundle-manifest.json"
MAX_FILES = 2000
MAX_FILE_BYTES = 16 * 1024 * 1024


class VerificationError(RuntimeError):
    pass


def _safe_relative(value: object) -> PurePosixPath:
    if not isinstance(value, str):
        raise VerificationError("manifest contains a non-string path")
    relative = PurePosixPath(value)
    if relative.is_absolute() or not relative.parts or any(
        part in {"", ".", ".."} for part in relative.parts
    ):
        raise VerificationError("manifest contains an unsafe path")
    return relative


def _read_regular(root: Path, relative: PurePosixPath) -> tuple[bytes, int]:
    path = root.joinpath(*relative.parts)
    cursor = root
    for part in relative.parts[:-1]:
        cursor /= part
        info = cursor.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise VerificationError(f"unsafe bundle parent: {relative.as_posix()}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    descriptor = os.open(path, flags)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise VerificationError(f"unsafe bundle file: {relative.as_posix()}")
        if before.st_size > MAX_FILE_BYTES:
            raise VerificationError(f"bundle file exceeds limit: {relative.as_posix()}")
        chunks = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise VerificationError(f"bundle file changed: {relative.as_posix()}")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise VerificationError(f"bundle file changed: {relative.as_posix()}")
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ):
        raise VerificationError(f"bundle file changed: {relative.as_posix()}")
    mode = stat.S_IMODE(before.st_mode)
    return b"".join(chunks), mode


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def verify(root: Path) -> dict[str, object]:
    data, manifest_mode = _read_regular(root, PurePosixPath(MANIFEST_NAME))
    if os.name != "nt" and manifest_mode != 0o600:
        raise VerificationError("bundle manifest mode is invalid")
    try:
        document = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise VerificationError("bundle manifest is invalid JSON") from error
    if not isinstance(document, dict) or set(document) != {
        "schema_version",
        "authenticity",
        "files",
        "inventory_sha256",
        "limitations",
    }:
        raise VerificationError("bundle manifest has an unsupported shape")
    if document["schema_version"] != SCHEMA_VERSION or document["authenticity"] is not False:
        raise VerificationError("bundle manifest has an unsupported contract")
    limitations = document["limitations"]
    if not isinstance(limitations, list) or not limitations or not all(
        isinstance(item, str) and item for item in limitations
    ):
        raise VerificationError("bundle manifest limitations are invalid")
    records = document["files"]
    if not isinstance(records, list) or not records or len(records) > MAX_FILES:
        raise VerificationError("bundle manifest inventory is invalid")
    if document["inventory_sha256"] != hashlib.sha256(_canonical(records)).hexdigest():
        raise VerificationError("bundle manifest inventory digest does not match")
    expected: dict[str, dict[str, object]] = {}
    previous = ""
    for record in records:
        if not isinstance(record, dict) or set(record) != {"path", "mode", "size", "sha256"}:
            raise VerificationError("bundle manifest contains an invalid file record")
        relative = _safe_relative(record["path"])
        key = relative.as_posix()
        if key <= previous:
            raise VerificationError("bundle manifest records are not sorted and unique")
        previous = key
        if (
            not isinstance(record["mode"], int)
            or record["mode"] not in {0o644, 0o755}
            or not isinstance(record["size"], int)
            or isinstance(record["size"], bool)
            or not 0 <= record["size"] <= MAX_FILE_BYTES
            or not isinstance(record["sha256"], str)
            or len(record["sha256"]) != 64
        ):
            raise VerificationError("bundle manifest contains invalid file metadata")
        expected[key] = record
    if _LAUNCHER_PATH not in expected:
        raise VerificationError("bundle manifest does not bind its launcher")
    observed: set[str] = set()
    for path in root.rglob("*"):
        relative = path.relative_to(root).as_posix()
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise VerificationError(f"bundle contains a link: {relative}")
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode) or relative == MANIFEST_NAME or relative not in expected:
            if relative != MANIFEST_NAME:
                raise VerificationError(f"bundle contains an unreviewed file: {relative}")
            continue
        record = expected[relative]
        contents, mode = _read_regular(root, PurePosixPath(relative))
        if (
            len(contents) != record["size"]
            or (os.name != "nt" and mode != record["mode"])
            or hashlib.sha256(contents).hexdigest() != record["sha256"]
        ):
            raise VerificationError(f"bundle file verification failed: {relative}")
        observed.add(relative)
    missing = set(expected).difference(observed)
    if missing:
        raise VerificationError(f"bundle inventory is incomplete: {min(missing)}")
    return {"schema_version": SCHEMA_VERSION, "status": "verified", "files": len(expected)}


_LAUNCHER_PATH = "cops_headless.py"


def main() -> int:
    root = Path(__file__).resolve().parent
    sys.dont_write_bytecode = True
    try:
        result = verify(root)
    except (OSError, VerificationError) as error:
        print(f"bundle verification failed: {error}", file=sys.stderr)
        return 2
    arguments = sys.argv[1:]
    if arguments == ["--verify"]:
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0
    sys.path.insert(0, str(root))
    from cops.cli import main as cops_main

    return cops_main(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
'''


class ExportError(RuntimeError):
    """A standalone export request is unsafe or cannot be verified."""


@dataclass(frozen=True)
class _ExportFile:
    source: Path | None
    destination: PurePosixPath
    mode: int
    data: bytes


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _safe_relative(value: str | Path | PurePosixPath) -> PurePosixPath:
    relative = PurePosixPath(str(value))
    if relative.is_absolute() or not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
        raise ExportError(f"unsafe package path: {value}")
    return relative


def _read_regular(path: Path, root: Path) -> tuple[bytes, int]:
    try:
        relative = path.relative_to(root)
    except ValueError as error:
        raise ExportError("package file escapes its installed root") from error
    cursor = root
    for part in relative.parts[:-1]:
        cursor /= part
        try:
            info = cursor.lstat()
        except OSError as error:
            raise ExportError(f"cannot inspect package file parent: {relative}") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ExportError(f"unsafe package file parent: {relative}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ExportError(f"cannot open package file: {relative}") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ExportError(f"package file is not a private regular file: {relative}")
        if before.st_size > _MAX_FILE_BYTES:
            raise ExportError(f"package file exceeds the per-file limit: {relative}")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise ExportError(f"package file changed while reading: {relative}")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise ExportError(f"package file changed while reading: {relative}")
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ):
        raise ExportError(f"package file changed while reading: {relative}")
    return b"".join(chunks), 0o755 if before.st_mode & 0o111 else 0o644


def _required_installed_paths(paths: set[PurePosixPath]) -> None:
    required = {
        PurePosixPath("cops/__init__.py"),
        PurePosixPath("cops/_bundle/catalog/features.json"),
        PurePosixPath("cops/_bundle/catalog/operations.json"),
        PurePosixPath("cops/_bundle/catalog/schemas/headless-bundle.schema.json"),
        PurePosixPath("cops/_bundle/catalog/schemas/operation.schema.json"),
        PurePosixPath("cops/_bundle/catalog/schemas/operation-request.schema.json"),
        PurePosixPath("cops/_bundle/catalog/schemas/operation-result.schema.json"),
        PurePosixPath("cops/_bundle/catalog/schemas/operation-run.schema.json"),
    }
    missing = required.difference(paths)
    if missing:
        raise ExportError(f"installed package is missing required metadata: {min(missing).as_posix()}")
    manifests = {
        path
        for path in paths
        if len(path.parts) == 7
        and path.parts[:3] == ("cops", "_bundle", "plugins")
        and path.parts[-2:] == ("org.cops", "operations.json")
    }
    if len(manifests) != 23:
        raise ExportError("installed package must contain exactly 23 operation manifests")


def _installed_graph() -> tuple[_ExportFile, ...] | None:
    try:
        distribution = importlib.metadata.distribution("cops")
    except importlib.metadata.PackageNotFoundError:
        return None
    if distribution.read_text("RECORD") is None:
        return None
    installed_package = Path(distribution.locate_file("cops")).absolute()
    try:
        if not installed_package.samefile(_PACKAGE_ROOT):
            return None
    except OSError:
        return None
    selected: list[_ExportFile] = []
    destinations: set[PurePosixPath] = set()
    for entry in distribution.files or ():
        raw = str(entry)
        if raw.split("/", 1)[0] != "cops":
            continue
        relative = _safe_relative(raw)
        if "__pycache__" in relative.parts or relative.suffix in {".pyc", ".pyo"}:
            continue
        if entry.hash is None or entry.hash.mode != "sha256":
            raise ExportError(f"installed package record is not hash-bound: {relative.as_posix()}")
        source = Path(distribution.locate_file(entry)).absolute()
        data, mode = _read_regular(source, installed_package.parent)
        encoded = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        if encoded != entry.hash.value or entry.size != len(data):
            raise ExportError(f"installed package differs from its wheel record: {relative.as_posix()}")
        if relative in destinations:
            raise ExportError(f"installed package record is duplicated: {relative.as_posix()}")
        destinations.add(relative)
        selected.append(_ExportFile(source=source, destination=relative, mode=mode, data=data))
    _required_installed_paths(destinations)
    return tuple(sorted(selected, key=lambda item: item.destination.as_posix()))


def _source_graph() -> tuple[_ExportFile, ...]:
    try:
        graph: tuple[GraphFile, ...] = source_package_files(_SOURCE_ROOT)
    except PackageGraphError as error:
        raise ExportError(str(error)) from error
    selected: list[_ExportFile] = []
    for item in graph:
        data, mode = _read_regular(item.source, _SOURCE_ROOT)
        if (
            len(data) != item.size
            or (_POSIX_MODE_BITS and mode != item.mode)
            or hashlib.sha256(data).hexdigest() != item.sha256
        ):
            raise ExportError(f"source package graph changed while exporting: {item.destination}")
        selected.append(_ExportFile(source=item.source, destination=item.destination, mode=item.mode, data=data))
    _required_installed_paths({item.destination for item in selected})
    return tuple(selected)


def _export_graph() -> tuple[_ExportFile, ...]:
    installed = _installed_graph()
    return installed if installed is not None else _source_graph()


def _validate_destination(raw: str) -> Path:
    requested = Path(raw)
    if not raw or not requested.is_absolute() or ".." in requested.parts:
        raise ExportError("--output must be a new absolute path without traversal")
    destination = requested.absolute()
    if destination.exists() or destination.is_symlink():
        raise ExportError("--output must not already exist")
    parent = destination.parent
    try:
        parent_info = parent.lstat()
    except OSError as error:
        raise ExportError("--output parent must already exist") from error
    if stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode):
        raise ExportError("--output parent must be a real directory")
    cursor = parent
    while cursor != cursor.parent:
        info = cursor.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ExportError("--output path traverses an unsafe parent")
        cursor = cursor.parent
    for protected in (_SOURCE_ROOT, _PACKAGE_ROOT):
        try:
            if os.path.commonpath((str(destination), str(protected))) == str(protected):
                raise ExportError("--output must be outside package source roots")
        except ValueError as error:
            raise ExportError("--output is not comparable to package source roots") from error
    return destination


def _record(item: _ExportFile) -> dict[str, object]:
    return {
        "path": item.destination.as_posix(),
        "mode": item.mode,
        "size": len(item.data),
        "sha256": hashlib.sha256(item.data).hexdigest(),
    }


def export(destination: Path) -> dict[str, object]:
    graph = list(_export_graph())
    graph.append(
        _ExportFile(
            source=None,
            destination=PurePosixPath(_LAUNCHER_NAME),
            mode=0o755,
            data=_LAUNCHER,
        )
    )
    graph.sort(key=lambda item: item.destination.as_posix())
    if len(graph) > _MAX_FILES:
        raise ExportError("standalone package graph exceeds the file limit")
    records = [_record(item) for item in graph]
    manifest = {
        "schema_version": _SCHEMA_VERSION,
        "authenticity": False,
        "files": records,
        "inventory_sha256": hashlib.sha256(_canonical(records)).hexdigest(),
        "limitations": [
            "Co-located SHA-256 values detect accidental or post-export changes only.",
            "This bundle makes no publisher identity, signature, provenance, or authenticity claim.",
            "The operator must acquire and transport the bundle through an independently trusted channel.",
        ],
    }
    manifest_bytes = _canonical(manifest) + b"\n"
    temporary = Path(tempfile.mkdtemp(prefix=f".{destination.name}.tmp-", dir=destination.parent))
    try:
        os.chmod(temporary, 0o700)
        for item in graph:
            target = temporary.joinpath(*item.destination.parts)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            with target.open("xb") as stream:
                stream.write(item.data)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(target, item.mode)
        manifest_target = temporary / _MANIFEST_NAME
        with manifest_target.open("xb") as stream:
            stream.write(manifest_bytes)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(manifest_target, 0o600)
        if destination.exists() or destination.is_symlink():
            raise ExportError("--output was created concurrently")
        os.rename(temporary, destination)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    return {
        "schema_version": _SCHEMA_VERSION,
        "status": "exported",
        "output": str(destination),
        "files": len(graph),
        "authenticity": False,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="new absolute standalone bundle directory")
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        destination = _validate_destination(arguments.output)
        result = export(destination)
    except (ExportError, OSError) as error:
        print(f"export failed: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
