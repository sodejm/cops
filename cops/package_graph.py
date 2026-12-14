"""Closed, verified source graph shared by packaging and standalone export."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

_IGNORED_PARTS = {".git", "__pycache__", ".pytest_cache", "tests"}
_IGNORED_SUFFIXES = {".pyc", ".pyo"}
_DIAGNOSTIC_PACKAGE = Path("plugins/detection-hunting/sentinel-hunt-workbench")
_DIAGNOSTIC_FILES = ("plugin.json", "README.md", "docs/PLAYBOOK.md", "scripts/validate_package.py")
_DETECTION_QUALITY_PACKAGE = Path("plugins/detection-hunting/detection-quality-workbench")
_DETECTION_QUALITY_RUNTIME = (
    "skills/detection-quality-review/SKILL.md",
    "schemas/report.schema.json",
    "detectionquality",
    "rules",
    "fixtures",
)
_RUNTIME_FIXTURES = (
    "cops/contracts/fixtures/valid_assessment_input.json",
    "cops/contracts/fixtures/valid_detection_validation_outcomes.json",
)
_AUDIT_FILES = (
    "catalog/capabilities.json",
    "catalog/plugins.json",
    "catalog/scenarios.json",
    "catalog/attack_reference.json",
    "catalog/attack_coverage.json",
    "catalog/schemas",
    "agents/registry.json",
)
GENERATED_METADATA = (
    Path("catalog/features.json"),
    Path("catalog/operations.json"),
    Path("catalog/schemas/headless-bundle.schema.json"),
    Path("catalog/schemas/operation.schema.json"),
    Path("catalog/schemas/operation-request.schema.json"),
    Path("catalog/schemas/operation-result.schema.json"),
    Path("catalog/schemas/operation-run.schema.json"),
)
_MAX_SOURCE_FILE_BYTES = 16 * 1024 * 1024
_POSIX_MODE_BITS = os.name != "nt"


class PackageGraphError(RuntimeError):
    """The reviewed packaging graph is missing, unsafe, or locally modified."""


@dataclass(frozen=True)
class GraphFile:
    """One verified source file and its normalized output location."""

    source: Path
    destination: PurePosixPath
    mode: int
    size: int
    sha256: str
    data: bytes


@dataclass(frozen=True)
class _IndexEntry:
    mode: int
    oid: str


def _safe_relative(value: str | Path | PurePosixPath) -> Path:
    relative = Path(value)
    if relative.is_absolute() or not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
        raise PackageGraphError(f"unsafe package graph path: {value}")
    return relative


def _git_index(root: Path) -> tuple[dict[Path, _IndexEntry], str] | None:
    """Return stage-zero Git entries, or ``None`` for a built sdist."""

    if not os.path.lexists(root / ".git"):
        try:
            _read_regular(root / "PKG-INFO", root)
        except PackageGraphError:
            raise PackageGraphError("a Git index or verified source distribution is required") from None
        return None

    permitted = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG")
    git_env = {name: os.environ[name] for name in permitted if name in os.environ}
    git_env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_NO_LAZY_FETCH": "1",
            "LC_ALL": "C",
        }
    )
    try:
        listing = subprocess.run(
            ["git", "ls-files", "--stage", "-z"],
            cwd=root,
            env=git_env,
            capture_output=True,
            check=True,
        )
        object_format = subprocess.run(
            ["git", "rev-parse", "--show-object-format"],
            cwd=root,
            env=git_env,
            capture_output=True,
            check=True,
            text=True,
        ).stdout.strip()
    except OSError, subprocess.CalledProcessError:
        raise PackageGraphError("a Git index or verified source distribution is required") from None
    if object_format not in {"sha1", "sha256"}:
        raise PackageGraphError(f"unsupported Git object format: {object_format}")
    entries: dict[Path, _IndexEntry] = {}
    for record in listing.stdout.split(b"\0"):
        if not record:
            continue
        try:
            metadata, encoded_path = record.split(b"\t", 1)
            encoded_mode, encoded_oid, encoded_stage = metadata.split(b" ", 2)
            relative = _safe_relative(encoded_path.decode("utf-8"))
            mode = int(encoded_mode, 8)
            stage = int(encoded_stage)
            oid = encoded_oid.decode("ascii")
        except (UnicodeDecodeError, ValueError) as error:
            raise PackageGraphError("the Git index contains an unsupported entry") from error
        if stage != 0 or mode not in {0o100644, 0o100755}:
            raise PackageGraphError(f"unsafe Git index entry: {relative.as_posix()}")
        entries[relative] = _IndexEntry(mode=mode, oid=oid)
    return entries, object_format


def _assert_safe_ancestors(root: Path, path: Path) -> None:
    try:
        relative = path.relative_to(root)
    except ValueError as error:
        raise PackageGraphError(f"package input escapes its root: {path}") from error
    cursor = root
    for part in relative.parts[:-1]:
        cursor /= part
        try:
            info = cursor.lstat()
        except OSError as error:
            raise PackageGraphError(f"cannot inspect package input parent: {cursor}") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise PackageGraphError(f"package input parent is unsafe: {cursor}")


def _read_regular(path: Path, root: Path) -> tuple[bytes, os.stat_result]:
    _assert_safe_ancestors(root, path)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise PackageGraphError(f"cannot open package input: {path.relative_to(root)}") from error
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise PackageGraphError(f"package input is not a private regular file: {path.relative_to(root)}")
        if before.st_size > _MAX_SOURCE_FILE_BYTES:
            raise PackageGraphError(f"package input exceeds the per-file limit: {path.relative_to(root)}")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise PackageGraphError(f"package input changed while reading: {path.relative_to(root)}")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise PackageGraphError(f"package input changed while reading: {path.relative_to(root)}")
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ):
        raise PackageGraphError(f"package input changed while reading: {path.relative_to(root)}")
    return b"".join(chunks), before


def _verify_file(
    root: Path,
    relative: Path,
    index: tuple[dict[Path, _IndexEntry], str] | None,
) -> GraphFile:
    relative = _safe_relative(relative)
    data, info = _read_regular(root / relative, root)
    executable = bool(info.st_mode & 0o111)
    if index is not None:
        entries, object_format = index
        entry = entries.get(relative)
        if entry is None:
            raise PackageGraphError(f"package input is not tracked: {relative.as_posix()}")
        expected_executable = entry.mode == 0o100755
        if _POSIX_MODE_BITS and executable != expected_executable:
            raise PackageGraphError(f"package input mode differs from the Git index: {relative.as_posix()}")
        executable = expected_executable
        digest = hashlib.new(object_format)
        digest.update(f"blob {len(data)}\0".encode("ascii"))
        digest.update(data)
        if digest.hexdigest() != entry.oid:
            raise PackageGraphError(f"package input bytes differ from the Git index: {relative.as_posix()}")
    normalized_mode = 0o755 if executable else 0o644
    return GraphFile(
        source=root / relative,
        destination=PurePosixPath(relative.as_posix()),
        mode=normalized_mode,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        data=data,
    )


def _regular_files(root: Path, relative: Path) -> Iterable[Path]:
    relative = _safe_relative(relative)
    path = root / relative
    try:
        info = path.lstat()
    except OSError as error:
        raise PackageGraphError(f"declared package input is missing: {relative.as_posix()}") from error
    if stat.S_ISLNK(info.st_mode):
        raise PackageGraphError(f"declared package input is linked: {relative.as_posix()}")
    candidates = [path] if stat.S_ISREG(info.st_mode) else sorted(path.rglob("*"))
    found = False
    for candidate in candidates:
        candidate_relative = candidate.relative_to(root)
        try:
            candidate_info = candidate.lstat()
        except OSError as error:
            raise PackageGraphError(f"cannot inspect package input: {candidate_relative.as_posix()}") from error
        if stat.S_ISLNK(candidate_info.st_mode):
            raise PackageGraphError(f"declared package input is linked: {candidate_relative.as_posix()}")
        if (
            _IGNORED_PARTS.intersection(candidate_relative.parts) and not stat.S_ISREG(info.st_mode)
        ) or candidate.suffix in _IGNORED_SUFFIXES:
            continue
        if stat.S_ISREG(candidate_info.st_mode):
            found = True
            yield candidate_relative
    if not found:
        raise PackageGraphError(f"declared package input is empty: {relative.as_posix()}")


def _json_object(root: Path, relative: Path) -> dict[str, Any]:
    data, _ = _read_regular(root / relative, root)
    try:
        document = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise PackageGraphError(f"invalid package graph JSON: {relative.as_posix()}") from error
    if not isinstance(document, dict):
        raise PackageGraphError(f"package graph JSON must be an object: {relative.as_posix()}")
    return document


def declared_bundle_files(root: Path, *, require_generated: bool = True) -> tuple[GraphFile, ...]:
    """Return the exact source assets installed below ``cops/_bundle``."""

    root = root.absolute()
    index = _git_index(root)
    from cops.skill_install import SKILLS

    requested = [Path(value) for value in (*_AUDIT_FILES, *_RUNTIME_FIXTURES)]
    plugin_index = _json_object(root, Path("catalog/plugins.json"))
    coverage = _json_object(root, Path("catalog/attack_coverage.json"))
    plugins = plugin_index.get("plugins")
    mappings = coverage.get("mappings")
    if not isinstance(plugins, list) or not isinstance(mappings, list):
        raise PackageGraphError("catalog indexes do not expose reviewed package lists")
    for plugin in plugins:
        if not isinstance(plugin, dict) or not isinstance(plugin.get("path"), str):
            raise PackageGraphError("catalog/plugins.json contains an unsafe package record")
        requested.append(_safe_relative(plugin["path"]) / "package.json")
    for mapping in mappings:
        if isinstance(mapping, dict) and isinstance(mapping.get("validation_fixture"), str):
            requested.append(_safe_relative(mapping["validation_fixture"]))
    requested.extend(_DIAGNOSTIC_PACKAGE / value for value in _DIAGNOSTIC_FILES)
    requested.extend(_DETECTION_QUALITY_PACKAGE / value for value in _DETECTION_QUALITY_RUNTIME)
    for spec in SKILLS:
        package = Path("plugins") / spec.category / spec.plugin_id
        requested.append(package / "skills" / spec.source_skill / "SKILL.md")
        requested.extend(package / asset for asset in spec.assets)
        requested.extend(_safe_relative(source) for source in spec.extra_assets)
    if require_generated:
        requested.extend(GENERATED_METADATA)
        operation_manifests = sorted(root.glob("plugins/*/*/org.cops/operations.json"))
        if len(operation_manifests) != 23:
            raise PackageGraphError("generated operation metadata must contain exactly 23 plugin manifests")
        requested.extend(path.relative_to(root) for path in operation_manifests)

    selected: set[Path] = set()
    for relative in requested:
        selected.update(_regular_files(root, relative))
    return tuple(_verify_file(root, relative, index) for relative in sorted(selected))


def source_package_files(root: Path, *, require_generated: bool = True) -> tuple[GraphFile, ...]:
    """Return the exact standalone package graph for a Git checkout or sdist."""

    root = root.absolute()
    index = _git_index(root)
    python_files: set[Path] = set()
    if index is not None:
        python_files.update(
            relative for relative in index[0] if relative.parts[:1] == ("cops",) and relative.suffix == ".py"
        )
    else:
        python_files.update(path.relative_to(root) for path in (root / "cops").rglob("*.py"))
    output: list[GraphFile] = []
    for relative in sorted(python_files):
        output.append(_verify_file(root, relative, index))
    for item in declared_bundle_files(root, require_generated=require_generated):
        output.append(
            GraphFile(
                source=item.source,
                destination=PurePosixPath("cops/_bundle") / item.destination,
                mode=item.mode,
                size=item.size,
                sha256=item.sha256,
                data=item.data,
            )
        )
    destinations = [item.destination for item in output]
    if len(destinations) != len(set(destinations)):
        raise PackageGraphError("the standalone package graph contains duplicate outputs")
    return tuple(sorted(output, key=lambda item: item.destination.as_posix()))


def copy_declared_bundle(root: Path, destination: Path) -> None:
    """Copy the verified bundle graph into a build tree."""

    for item in declared_bundle_files(root):
        target = destination.joinpath(*item.destination.parts)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        target.write_bytes(item.data)
        os.chmod(target, item.mode)
