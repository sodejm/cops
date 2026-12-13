"""Contract tests for the generated COPS orchestration host adapters."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[1]
COPILOT_TOOLS = {
    "cops/request",
    "cops/cops.list_skills",
    "cops/cops.run_skill",
    "cops/cops.run_flow",
    "cops/cops.resume",
}
HOST_OUTPUTS = {
    ".github/agents/cops.agent.md",
    ".claude/agents/cops-orchestrator.md",
    ".codex/agents/cops-orchestrator.toml",
    ".cursor/agents/cops-orchestrator.md",
}
LEGACY_COPILOT = Path(__file__).parent / "fixtures/cops-agent-legacy.md"


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    """Use a disposable complete checkout so generation never changes the source tree."""
    root = tmp_path / "checkout"
    shutil.copytree(
        SOURCE,
        root,
        ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", ".pytest_cache"),
    )
    return root


def _generator():
    from cops.orchestration_adapters import generate_orchestration_adapters

    return generate_orchestration_adapters


def _managed_paths(root: Path) -> set[Path]:
    generated_roots = (".github/agents", ".claude/agents", ".codex/agents", ".cursor/agents")
    return {
        path.relative_to(root)
        for relative in generated_roots
        for path in (root / relative).glob("cops*")
        if path.is_file() and "COPS-owned orchestration adapter" in path.read_text(encoding="utf-8", errors="replace")
    }


def _write_valid_profile(root: Path) -> Path:
    source = root / "agents/profiles/cops-orchestrator.agent.md"
    source.write_text(
        "---\nname: cops-orchestrator\ndescription: Bounded offline COPS operator\n---\n"
        "Use only the fixed COPS tools and report unavailable transports.\n",
        encoding="utf-8",
    )
    return source


def test_generates_one_named_entry_per_host_and_preserves_specialists(checkout: Path) -> None:
    """All hosts get one operator while Copilot retains 27 hidden registry projections."""
    generate = _generator()
    generate(checkout, check=False)
    bytes_after_first = {path: (checkout / path).read_bytes() for path in _managed_paths(checkout)}
    second = generate(checkout, check=False)

    assert second == []
    assert bytes_after_first == {path: (checkout / path).read_bytes() for path in _managed_paths(checkout)}
    assert {Path(path) for path in HOST_OUTPUTS} <= _managed_paths(checkout)

    registry = json.loads((checkout / "agents/registry.json").read_text(encoding="utf-8"))
    specialists = registry["specialists"]
    assert len(specialists) == 27
    projected = sorted((checkout / ".github/agents").glob("cops-*.agent.md"))
    assert len(projected) == 27
    operator = (checkout / ".github/agents/cops.agent.md").read_text(encoding="utf-8")
    assert "name: cops-orchestrator" in operator
    assert COPILOT_TOOLS == {
        line.removeprefix("  - ").strip() for line in operator.splitlines() if line.startswith("  - cops/")
    }
    for specialist in specialists:
        projection = checkout / ".github/agents" / f"{specialist['id']}.agent.md"
        text = projection.read_text(encoding="utf-8")
        assert f"name: {specialist['id']}" in text
        assert "user-invocable: false" in text
        assert "tools: []" in text


def test_public_check_keeps_marketplaces_and_squad_unchanged(checkout: Path) -> None:
    """Adapter generation composes with independently managed marketplace and Squad files."""
    generate = _generator()
    squad = checkout / ".claude/agents/squad.md"
    marketplace = checkout / ".github/plugin/marketplace.json"
    before = {path: path.read_bytes() for path in (squad, marketplace)}

    generate(checkout, check=False)
    assert generate(checkout, check=True) == []
    result = subprocess.run(
        [sys.executable, "-m", "cops", "generate", "--check"],
        cwd=checkout,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert before == {path: path.read_bytes() for path in before}


def test_check_detects_missing_modified_and_obsolete_without_mutation(checkout: Path) -> None:
    """Read-only drift checking reports every managed discrepancy and makes no repair."""
    generate = _generator()
    generate(checkout, check=False)
    missing = checkout / ".cursor/agents/cops-orchestrator.md"
    missing.unlink()
    modified = checkout / ".github/agents/cops.agent.md"
    modified.write_text("modified\n", encoding="utf-8")
    obsolete = checkout / ".claude/agents/obsolete-cops.md"
    obsolete.write_text("<!-- COPS-owned orchestration adapter -->\nobsolete\n", encoding="utf-8")
    before = {path: path.read_bytes() if path.exists() else None for path in (missing, modified, obsolete)}

    with pytest.raises(Exception, match="(?i)(missing|modified|obsolete|stale)"):
        generate(checkout, check=True)

    assert before == {path: path.read_bytes() if path.exists() else None for path in before}


def test_incidental_marker_does_not_transfer_ownership(checkout: Path) -> None:
    """Only a generated header can authorize replacement or obsolete-file removal."""
    generate = _generator()
    unrelated = checkout / ".claude/agents/notes.md"
    unrelated.write_text("Notes mention COPS-owned orchestration adapter in prose.\n", encoding="utf-8")
    target = checkout / ".cursor/agents/cops-orchestrator.md"
    target.write_text("Owner notes mention COPS-owned orchestration adapter in prose.\n", encoding="utf-8")

    with pytest.raises(Exception, match="unmarked destination conflicts"):
        generate(checkout, check=False)

    assert unrelated.read_text(encoding="utf-8") == "Notes mention COPS-owned orchestration adapter in prose.\n"
    assert target.read_text(encoding="utf-8") == "Owner notes mention COPS-owned orchestration adapter in prose.\n"
    target.unlink()
    generate(checkout, check=False)
    assert unrelated.read_text(encoding="utf-8") == "Notes mention COPS-owned orchestration adapter in prose.\n"


def test_exact_legacy_copilot_adapter_migrates(checkout: Path) -> None:
    """The original unmarked Copilot adapter is the only migration exception."""
    legacy = LEGACY_COPILOT.read_bytes()
    assert hashlib.sha256(legacy).hexdigest() == ("f7386fd6fca997d2b1d219bc55fc34bca490d3e71322d07fbfb757e26a3e536d")
    target = checkout / ".github/agents/cops.agent.md"
    target.write_bytes(legacy)

    _generator()(checkout, check=False)

    assert target.read_bytes() != legacy
    assert "COPS-owned orchestration adapter" in target.read_text(encoding="utf-8")


def test_modified_legacy_copilot_adapter_is_preserved(checkout: Path) -> None:
    """A local instruction added to the former adapter must block all writes."""
    target = checkout / ".github/agents/cops.agent.md"
    customized = LEGACY_COPILOT.read_bytes() + b"\nLocal policy: ask before running a flow.\n"
    target.write_bytes(customized)
    missing = checkout / ".cursor/agents/cops-orchestrator.md"
    missing.unlink()

    with pytest.raises(Exception, match="unmarked destination conflicts"):
        _generator()(checkout, check=False)

    assert target.read_bytes() == customized
    assert not missing.exists()


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        ("duplicate_id", r"duplicate.*id"),
        ("malformed_profile", r"frontmatter|description|profile"),
        ("unsafe_contract_path", r"unsafe|contract.*path|outside"),
        ("symlink_escape", r"symlink|escape|unsafe"),
    ],
)
def test_invalid_sources_and_destinations_fail_before_mutation(checkout: Path, mutation: str, reason: str) -> None:
    """Every invalid preflight path fails closed before generator-owned files are touched."""
    generate = _generator()
    source = _write_valid_profile(checkout)
    registry = checkout / "agents/registry.json"
    data = json.loads(registry.read_text(encoding="utf-8"))
    if mutation == "duplicate_id":
        data["specialists"].append(dict(data["specialists"][0]))
        registry.write_text(json.dumps(data), encoding="utf-8")
    elif mutation == "malformed_profile":
        source.write_text("not frontmatter\n", encoding="utf-8")
    elif mutation == "unsafe_contract_path":
        data["specialists"][0]["contract_file"] = "../outside.agent.md"
        registry.write_text(json.dumps(data), encoding="utf-8")
    else:
        outside = checkout.parent / "outside"
        outside.mkdir()
        shutil.rmtree(checkout / ".cursor")
        (checkout / ".cursor").symlink_to(outside, target_is_directory=True)
    before = {path: path.read_bytes() for path in _managed_paths(checkout)}

    with pytest.raises(Exception, match=reason):
        generate(checkout, check=False)

    assert before == {path: path.read_bytes() for path in _managed_paths(checkout)}


def test_host_permissions_and_model_inheritance(checkout: Path) -> None:
    """Projections cannot create transport, execution, sandbox, or model authority."""
    _generator()(checkout, check=False)
    codex = tomllib.loads((checkout / ".codex/agents/cops-orchestrator.toml").read_text(encoding="utf-8"))
    assert {"model", "reasoning_effort", "sandbox", "permission"}.isdisjoint(codex)
    for path in HOST_OUTPUTS:
        text = (checkout / path).read_text(encoding="utf-8")
        assert "*" not in text.split("tools:", 1)[-1].split("---", 1)[0]
        assert "native execution" not in text.lower()
    assert "tools: []" in (checkout / ".github/agents/cops-pentest-specialist.agent.md").read_text(encoding="utf-8")
