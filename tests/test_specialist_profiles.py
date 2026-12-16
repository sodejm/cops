"""Unit tests for centralized specialist agent profiles and schema conformance."""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest

from cops.routing.catalog import get_specialist, load_specialists_registry

ROOT = Path(__file__).resolve().parents[1]

ASSESS_BINDINGS = {
    "cops-malware-analyst": "python3 -m cops assess malware_static",
    "cops-forensic-collector": "python3 -m cops assess forensic_evidence",
    "cops-compliance-auditor": "python3 -m cops assess compliance_evidence",
    "cops-appsec-engineer": "python3 -m cops assess application_security",
    "cops-ai-adversary-specialist": "python3 -m cops assess foundry_security",
}

CRITICAL_DRAFTING_STATEMENTS = (
    "Scoping, clarification, and drafting may proceed without execution authorization.",
    "Execution requires exact-plan approval, a ready authorized worker, and runtime scope enforcement.",
    "A specialist receipt records a handoff; it never substitutes for those execution controls.",
)

EXPANSION_PROFILE_MARKERS = {
    "cops-api-security-specialist": (
        "recorded request and response pairs",
        "roles, objects, endpoints, and inputs",
        "cops-appsec-engineer",
    ),
    "cops-cloud-posture-specialist": (
        "Terraform plans",
        "accounts, clusters, regions, services",
        "cops-identity-specialist",
    ),
    "cops-network-segmentation-specialist": (
        "firewall rules",
        "intended, permitted, and observed paths",
        "cops-pentest-specialist",
    ),
    "cops-secrets-remediation-specialist": (
        "redacted secret findings",
        "never requests, reconstructs, tests, or displays a secret value",
        "cops-forensic-collector",
    ),
    "cops-supply-chain-specialist": (
        "lockfiles, SBOMs",
        "declared, built, and deployed components",
        "cops-exposure-analyst",
    ),
    "cops-tls-crypto-specialist": (
        "certificate, TLS, JWT, or JWKS evidence",
        "never requests private keys",
        "cops-identity-specialist",
    ),
}

REQUIRED_HEADINGS = (
    "## Purpose",
    "## When to use me",
    "## When not to use me",
    "## What I need from you",
    "### To discuss",
    "### To analyze",
    "### To execute",
    "## Behavior flow",
    "## Handoffs",
    "## Boundaries and truth statements",
    "## Example requests",
)


def _contract_content(profile) -> str:
    return (ROOT / profile.contract_file).read_text(encoding="utf-8")


def _section(content: str, heading: str) -> str:
    match = re.search(
        rf"^{re.escape(heading)}\r?\n\r?\n(.*?)(?=^##(?:#)?\s|\Z)",
        content,
        re.MULTILINE | re.DOTALL,
    )
    assert match is not None, f"missing section: {heading}"
    return match.group(1).strip()


def _frontmatter_tools(content: str) -> tuple[str, ...]:
    frontmatter = re.match(r"\A---\r?\n(.*?)\r?\n---(?:\r?\n|\Z)", content, re.DOTALL)
    assert frontmatter is not None
    tools_block = re.search(
        r"^tools:\r?\n((?:  - .*\r?\n)*)",
        frontmatter.group(1) + "\n",
        re.MULTILINE,
    )
    assert tools_block is not None
    return tuple(line.removeprefix("  - ") for line in tools_block.group(1).splitlines())


def test_specialist_registry_schema():
    """Verify agents/registry.json conforms to specialist-profile.schema.json."""
    schema_path = ROOT / "catalog" / "schemas" / "specialist-profile.schema.json"
    registry_path = ROOT / "agents" / "registry.json"

    assert schema_path.is_file(), f"schema not found: {schema_path}"
    assert registry_path.is_file(), f"registry not found: {registry_path}"

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    registry = json.loads(registry_path.read_text(encoding="utf-8"))

    assert "specialists" in registry
    assert len(registry["specialists"]) == 27

    internal_ids = {
        value
        for specialist in registry["specialists"]
        for value in (specialist["id"], specialist["primary_plugin"], *specialist.get("required_permissions", []))
    }
    for specialist in registry["specialists"]:
        jsonschema.validate(instance=specialist, schema=schema)
        assert len(specialist["one_line_purpose"].split()) <= 12
        assert specialist["clarifying_question"].count("?") == 1
        guidance = (
            specialist["one_line_purpose"],
            specialist["clarifying_question"],
            specialist["first_step"],
            *(item for items in specialist["you_provide"].values() for item in items),
        )
        for text in guidance:
            assert not any(internal_id in text for internal_id in internal_ids), text


def test_specialist_profiles_files_exist_and_match_frontmatter():
    """Verify that every profile has a corresponding markdown file with valid frontmatter."""
    profiles = load_specialists_registry()
    assert len(profiles) == 27

    for profile in profiles:
        contract_path = ROOT / profile.contract_file
        assert contract_path.is_file(), f"contract file missing: {contract_path}"

        content = contract_path.read_text(encoding="utf-8")
        match = re.match(r"\A---\r?\n(.*?)\r?\n---(?:\r?\n|\Z)", content, re.DOTALL)
        assert match is not None, f"{contract_path} must start with YAML frontmatter"

        # Check key frontmatter attributes
        frontmatter = match.group(1)
        assert f"name: {profile.id}" in frontmatter
        assert f"domain: {profile.domain}" in frontmatter
        assert f"criticality: {profile.criticality}" in frontmatter
        assert _frontmatter_tools(content) == profile.tools


def test_all_specialist_charters_follow_the_template_and_registry_examples():
    """Every charter exposes the same reviewable flow and exact registry examples."""
    for profile in load_specialists_registry():
        content = _contract_content(profile)
        positions = [content.index(heading) for heading in REQUIRED_HEADINGS]
        assert positions == sorted(positions), f"section order drifted for {profile.id}"

        purpose = _section(content, "## Purpose")
        assert "\n" not in purpose
        assert purpose.endswith(".")

        behavior = _section(content, "## Behavior flow")
        flow_terms = ("Intake", "Clarify", "Draft", "Validate", "authorization gate", "Execute", "Report")
        flow_positions = [behavior.index(term) for term in flow_terms]
        assert flow_positions == sorted(flow_positions), f"behavior flow drifted for {profile.id}"

        examples = tuple(
            line.removeprefix("- ")
            for line in _section(content, "## Example requests").splitlines()
            if line.startswith("- ")
        )
        assert len(examples) >= 5
        assert examples == profile.example_prompts


def test_profile_tools_are_runnable_repository_entry_points():
    """Tool references are explicit COPS commands or existing Python scripts."""
    registered = json.loads(
        subprocess.check_output([sys.executable, "-m", "cops", "list", "--skills", "--json"], cwd=ROOT)
    )
    skill_ids = {entry["skill_id"] for entry in registered["skills"]}
    package_catalog = json.loads((ROOT / "catalog" / "plugins.json").read_text(encoding="utf-8"))
    package_ids = {entry["id"] for entry in package_catalog["plugins"]}
    checked: set[str] = set()
    for profile in load_specialists_registry():
        for tool in profile.tools:
            if tool in checked:
                continue
            checked.add(tool)
            parts = shlex.split(tool)
            if parts[:3] == ["python3", "-m", "cops"]:
                subcommand = parts[3]
                assert subcommand in {
                    "assess",
                    "demo",
                    "discovery",
                    "forensic",
                    "report",
                    "run",
                    "telemetry",
                    "web-api",
                }
                if subcommand == "run":
                    assert parts[4] in skill_ids, f"unknown runnable skill for {profile.id}: {tool}"
                if subcommand == "demo":
                    assert parts[4] in package_ids, f"unknown package for {profile.id}: {tool}"
                if subcommand == "discovery":
                    assert parts[4:] == ["inspect"]
                if subcommand == "web-api":
                    assert parts[4:] == ["inventory"]
                command = [sys.executable, "-m", "cops", *parts[3:]]
            else:
                script = ROOT / tool
                assert script.suffix == ".py", f"bare tool alias for {profile.id}: {tool}"
                assert script.is_file(), f"missing tool script for {profile.id}: {tool}"
                assert script.resolve().is_relative_to(ROOT)
                command = [sys.executable, str(script)]
            completed = subprocess.run(
                [*command, "--help"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert completed.returncode == 0, (
                f"unrunnable tool for {profile.id}: {tool}\n{completed.stdout}\n{completed.stderr}"
            )


def test_assessment_capabilities_are_bound_to_the_expected_specialists():
    profiles = {profile.id: profile for profile in load_specialists_registry()}
    for profile_id, command in ASSESS_BINDINGS.items():
        profile = profiles[profile_id]
        assert command in profile.tools
        assert command in _contract_content(profile)
    assert profiles["cops-malware-analyst"].primary_plugin == "soc-investigation-workbench"
    malware_decision = json.loads(
        subprocess.check_output(
            [sys.executable, "-m", "cops", "route", "Analyze this suspicious PowerShell script", "--json"],
            cwd=ROOT,
        )
    )
    assert malware_decision["status"] == "routed"
    assert malware_decision["primary_profile"]["id"] == "cops-malware-analyst"
    malware_charter = _contract_content(profiles["cops-malware-analyst"])
    assert "artifact envelope" in _section(malware_charter, "### To execute")
    assert "decoded artifact content is treated as data and is never executed" in _section(
        malware_charter, "## Boundaries and truth statements"
    )


def test_critical_charters_are_drafting_first_and_keep_execution_gates():
    for profile in load_specialists_registry():
        if not profile.is_critical:
            continue
        content = _contract_content(profile)
        for statement in CRITICAL_DRAFTING_STATEMENTS:
            assert statement in content, f"missing critical boundary in {profile.id}: {statement}"
        assert "authorization before planning" not in content.lower()


def test_expansion_profiles_define_specific_triad_focus():
    profiles = {profile.id: profile for profile in load_specialists_registry()}
    for profile_id in EXPANSION_PROFILE_MARKERS:
        profile = profiles[profile_id]
        assert profile.triad_focus
        assert profile.to_dict()["triad_focus"] == profile.triad_focus


def test_expansion_charters_keep_domain_specific_workflows_and_boundaries():
    profiles = {profile.id: profile for profile in load_specialists_registry()}
    for profile_id, markers in EXPANSION_PROFILE_MARKERS.items():
        content = _contract_content(profiles[profile_id])
        for marker in markers:
            assert marker in content, f"missing domain marker in {profile_id}: {marker}"


def test_specialist_plugins_exist_in_catalog():
    """Verify that every profile points to a valid primary plugin in catalog/plugins.json."""
    plugins_catalog = json.loads((ROOT / "catalog" / "plugins.json").read_text(encoding="utf-8"))
    catalog_ids = {p["id"] for p in plugins_catalog["plugins"]}

    profiles = load_specialists_registry()
    for profile in profiles:
        assert profile.primary_plugin in catalog_ids, (
            f"profile {profile.id} references non-existent plugin '{profile.primary_plugin}'"
        )


def test_get_specialist_lookup():
    """Verify direct profile lookup and error handling."""
    kql = get_specialist("cops-sentinel-kql-engineer")
    assert kql.id == "cops-sentinel-kql-engineer"
    assert kql.domain == "defensive-operations"
    assert not kql.is_critical

    with pytest.raises(ValueError, match="unknown specialist profile id"):
        get_specialist("cops-non-existent-profile")


def test_specialist_journey_schema_rejects_missing_tier():
    schema = json.loads((ROOT / "catalog/schemas/specialist-profile.schema.json").read_text())
    profile = json.loads((ROOT / "agents/registry.json").read_text())["specialists"][0]
    del profile["you_provide"]["to_execute"]
    with pytest.raises(jsonschema.ValidationError, match="to_execute"):
        jsonschema.validate(profile, schema)


@pytest.mark.parametrize("purpose", ["Review " + "evidence " * 11 + "offline", "Review cops-appsec-engineer findings"])
def test_specialist_journey_schema_rejects_unusable_purpose(purpose):
    schema = json.loads((ROOT / "catalog/schemas/specialist-profile.schema.json").read_text())
    profile = json.loads((ROOT / "agents/registry.json").read_text())["specialists"][0]
    profile["one_line_purpose"] = purpose
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(profile, schema)
