"""Generate bounded host agent projections from the COPS operator and registry."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .validation import ValidationError

SOURCE = Path("agents/profiles/cops-orchestrator.agent.md")
REGISTRY = Path("agents/registry.json")
MARKER = "COPS-owned orchestration adapter"
OPERATOR_PATHS = (
    Path(".github/agents/cops.agent.md"),
    Path(".claude/agents/cops-orchestrator.md"),
    Path(".codex/agents/cops-orchestrator.toml"),
    Path(".cursor/agents/cops-orchestrator.md"),
)
TOOL_ALLOWLIST = (
    "cops/request",
    "cops/cops.list_skills",
    "cops/cops.run_skill",
    "cops/cops.run_flow",
    "cops/cops.resume",
)
# SHA-256 of the unmodified .github/agents/cops.agent.md at base 097c903.
# Only that exact unmarked file may be migrated without an ownership marker.
LEGACY_COPILOT_SHA256 = "f7386fd6fca997d2b1d219bc55fc34bca490d3e71322d07fbfb757e26a3e536d"
SPECIALIST_ID = re.compile(r"cops-[a-z0-9]+(?:-[a-z0-9]+)*\Z")


def _path(root: Path, relative: Path, *, source: bool = False) -> Path:
    """Reject unsafe paths and symlinks, including a missing leaf's ancestors."""

    if relative.is_absolute() or not relative.parts or any(part in {"", ".", ".."} for part in relative.parts):
        raise ValidationError(f"unsafe path: {relative}")
    current = root
    if current.is_symlink():
        raise ValidationError(f"symlink root is unsafe: {root}")
    for index, part in enumerate(relative.parts):
        current = current / part
        if current.is_symlink():
            raise ValidationError(f"symlink path is unsafe: {relative}")
        if current.exists() and index < len(relative.parts) - 1 and not current.is_dir():
            raise ValidationError(f"path component is not a directory: {relative}")
    if source and not current.is_file():
        raise ValidationError(f"missing source file: {relative}")
    if current.exists() and current.is_dir():
        raise ValidationError(f"expected a file at {relative}")
    return current


def _read(root: Path, relative: Path) -> str:
    path = _path(root, relative, source=True)
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ValidationError(f"cannot read {relative}: {error}") from error
    if "\r" in content or "\x00" in content:
        raise ValidationError(f"{relative} must be UTF-8 text with LF line endings")
    return content


def _frontmatter(text: str, relative: Path, *, expected_name: str) -> tuple[str, str]:
    match = re.match(r"\A---\n(.*?)\n---\n(.*)\Z", text, re.DOTALL)
    if not match:
        raise ValidationError(f"{relative} must have YAML frontmatter and a body")
    header, body = match.groups()
    fields: dict[str, str] = {}
    for line in header.splitlines():
        if ":" not in line:
            raise ValidationError(f"{relative} has malformed frontmatter")
        key, value = line.split(":", 1)
        if key in fields or not key or not value.strip():
            raise ValidationError(f"{relative} has malformed frontmatter")
        fields[key] = value.strip()
    if fields.get("name") != expected_name:
        raise ValidationError(f"{relative} frontmatter name must be {expected_name}")
    if set(fields) != {"name", "description"}:
        raise ValidationError(f"{relative} has unexpected frontmatter fields")
    description = fields.get("description", "")
    if not description or len(description) > 1024 or any(ord(char) < 32 for char in description):
        raise ValidationError(f"{relative} needs a valid description")
    if not body.strip():
        raise ValidationError(f"{relative} needs a nonempty body")
    return description, body.strip() + "\n"


def _contract_profile(text: str, relative: Path, *, expected_name: str) -> None:
    """Check identity without flattening the specialist's list-valued YAML."""

    match = re.match(r"\A---\n(.*?)\n---\n(.*)\Z", text, re.DOTALL)
    if not match or not match.group(2).strip():
        raise ValidationError(f"{relative} needs frontmatter and a body")
    names = re.findall(r"^name:\s*(.*?)\s*$", match.group(1), re.MULTILINE)
    if names != [expected_name]:
        raise ValidationError(f"{relative} frontmatter name must be {expected_name}")


def _registry(root: Path) -> list[tuple[str, str]]:
    try:
        data = json.loads(_read(root, REGISTRY))
    except json.JSONDecodeError as error:
        raise ValidationError(f"{REGISTRY} is invalid JSON: {error}") from error
    if not isinstance(data, dict) or data.get("schema_version") != "1.0":
        raise ValidationError(f"{REGISTRY} requires schema_version 1.0")
    raw = data.get("specialists")
    if not isinstance(raw, list) or not raw:
        raise ValidationError(f"{REGISTRY}.specialists must be a nonempty array")
    specialists: list[tuple[str, str]] = []
    seen: set[str] = set()
    for index, record in enumerate(raw):
        if not isinstance(record, dict):
            raise ValidationError(f"{REGISTRY}.specialists[{index}] must be an object")
        identifier = record.get("id")
        if not isinstance(identifier, str) or not SPECIALIST_ID.fullmatch(identifier):
            raise ValidationError(f"unsafe specialist id at {REGISTRY}.specialists[{index}]")
        if identifier in seen:
            raise ValidationError(f"duplicate specialist id: {identifier}")
        seen.add(identifier)
        contract = record.get("contract_file")
        expected = f"agents/profiles/{identifier}.agent.md"
        if contract != expected:
            raise ValidationError(f"unsafe contract path for {identifier}; expected {expected}")
        description = record.get("description")
        if not isinstance(description, str) or not description.strip() or any(ord(c) < 32 for c in description):
            raise ValidationError(f"invalid description for {identifier}")
        _contract_profile(_read(root, Path(contract)), Path(contract), expected_name=identifier)
        specialists.append((identifier, description.strip()))
    return specialists


def _yaml_scalar(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _operator_markdown(description: str, body: str, *, copilot: bool) -> bytes:
    header = ["---", "name: cops-orchestrator", f"description: {_yaml_scalar(description)}"]
    if copilot:
        header.extend(["tools:", *(f"  - {tool}" for tool in TOOL_ALLOWLIST)])
    header.extend(["---", "", f"<!-- {MARKER} -->", "", body.rstrip(), ""])
    return "\n".join(header).encode("utf-8")


def _operator_codex(description: str, body: str) -> bytes:
    document = (
        f"# {MARKER}\n"
        f"name = {_yaml_scalar('cops-orchestrator')}\n"
        f"description = {_yaml_scalar(description)}\n"
        f"developer_instructions = {_yaml_scalar(body)}\n"
    )
    return document.encode("utf-8")


def _specialist_markdown(identifier: str, description: str) -> bytes:
    contract = f"agents/profiles/{identifier}.agent.md"
    document = (
        "---\n"
        f"name: {identifier}\n"
        f"description: {_yaml_scalar(description)}\n"
        "user-invocable: false\n"
        "tools: []\n"
        "---\n\n"
        f"<!-- {MARKER} -->\n\n"
        f"# {identifier}\n\n"
        f"Delegation-only COPS specialist. Read the registered contract at `{contract}` "
        "before a bounded handoff. This projection grants no tools or execution authority. "
        "Do not treat a recommendation as a started worker or completed action.\n"
    )
    return document.encode("utf-8")


def _legacy_copilot(actual: bytes) -> bool:
    """Recognize the one fixed unmarked file that this feature migrates."""

    return hashlib.sha256(actual).hexdigest() == LEGACY_COPILOT_SHA256


def _owned(actual: bytes) -> bool:
    """Recognize only a marker in the generated header, not incidental body text."""

    html_marker = f"<!-- {MARKER} -->\n".encode()
    if actual.startswith(html_marker) or actual.startswith(f"# {MARKER}\n".encode()):
        return True
    return bool(re.match(rb"\A---\n(?:[^\n]*\n)*?---\n\n" + re.escape(html_marker), actual))


@dataclass(frozen=True)
class AdapterPlan:
    root: Path
    expected: dict[Path, bytes]
    obsolete: tuple[Path, ...]

    def preflight_writes(self) -> None:
        """Catch destination conflicts before any marketplace or adapter write."""

        for relative, expected in self.expected.items():
            path = _path(self.root, relative)
            if not path.exists():
                continue
            actual = path.read_bytes()
            if actual == expected or _owned(actual):
                continue
            if relative == OPERATOR_PATHS[0] and _legacy_copilot(actual):
                continue
            raise ValidationError(f"unmarked destination conflicts with generated adapter: {relative}")

    def apply(self, *, check: bool) -> list[Path]:
        """Compare or atomically write planned outputs after all source preflight."""

        if not check:
            self.preflight_writes()
        changed: list[Path] = []
        drift: list[str] = []
        for relative, expected in self.expected.items():
            path = _path(self.root, relative)
            actual = path.read_bytes() if path.exists() else None
            if actual == expected:
                continue
            changed.append(relative)
            drift.append(f"{'missing' if actual is None else 'modified'}: {relative}")
            if check:
                continue
        for relative in self.obsolete:
            changed.append(relative)
            drift.append(f"obsolete: {relative}")
        if check:
            if drift:
                raise ValidationError("generated orchestration adapters are stale: " + "; ".join(drift))
            return []

        # No mutation occurs before every expected destination has passed conflict checks.
        for relative in changed:
            if relative in self.expected:
                target = _path(self.root, relative)
                target.parent.mkdir(parents=True, exist_ok=True)
                descriptor, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
                try:
                    with os.fdopen(descriptor, "wb") as stream:
                        stream.write(self.expected[relative])
                    os.replace(temporary, target)
                finally:
                    if os.path.exists(temporary):
                        os.unlink(temporary)
            else:
                target = _path(self.root, relative)
                if target.is_file() and _owned(target.read_bytes()):
                    target.unlink()
        return changed


def plan_orchestration_adapters(root: Path) -> AdapterPlan:
    """Validate all inputs, paths and ownership before generating any file."""

    root = Path(root)
    description, body = _frontmatter(_read(root, SOURCE), SOURCE, expected_name="cops-orchestrator")
    specialists = _registry(root)
    expected: dict[Path, bytes] = {
        OPERATOR_PATHS[0]: _operator_markdown(description, body, copilot=True),
        OPERATOR_PATHS[1]: _operator_markdown(description, body, copilot=False),
        OPERATOR_PATHS[2]: _operator_codex(description, body),
        OPERATOR_PATHS[3]: _operator_markdown(description, body, copilot=False),
    }
    for identifier, specialist_description in specialists:
        expected[Path(f".github/agents/{identifier}.agent.md")] = _specialist_markdown(
            identifier, specialist_description
        )
    for relative in expected:
        _path(root, relative)

    obsolete: list[Path] = []
    for parent in {path.parent for path in expected}:
        directory = root / parent
        if not directory.exists():
            continue
        for candidate in directory.iterdir():
            relative = candidate.relative_to(root)
            if relative in expected:
                continue
            if candidate.is_symlink():
                continue
            if candidate.is_file() and _owned(candidate.read_bytes()):
                obsolete.append(relative)
    return AdapterPlan(root, expected, tuple(sorted(obsolete)))


def generate_orchestration_adapters(root: Path, *, check: bool) -> list[Path]:
    """Generate or read-only check the four host adapters and Copilot specialists."""

    return plan_orchestration_adapters(root).apply(check=check)
