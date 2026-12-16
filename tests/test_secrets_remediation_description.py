"""Offline capability descriptions for the secrets remediation workbench."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKBENCH = "secrets-remediation-workbench"
PACKAGE = ROOT / "plugins" / "identity-access" / WORKBENCH


def test_secrets_workbench_publishes_offline_evidence_scope() -> None:
    portable = json.loads((PACKAGE / "plugin.json").read_text(encoding="utf-8"))
    codex = json.loads((PACKAGE / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8"))
    claude = json.loads((PACKAGE / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    description = portable["description"]
    assert all(term in description.lower() for term in ("review", "supplied", "redacted", "offline", "correction"))
    assert codex["description"] == claude["description"] == codex["interface"]["longDescription"] == description

    short_description = codex["interface"]["shortDescription"].lower()
    assert all(term in short_description for term in ("review", "supplied", "redacted", "offline"))

    for relative in (".github/plugin/marketplace.json", ".claude-plugin/marketplace.json"):
        marketplace = json.loads((ROOT / relative).read_text(encoding="utf-8"))
        entry = next(plugin for plugin in marketplace["plugins"] if plugin["name"] == WORKBENCH)
        assert entry["description"] == description


def test_secrets_workbench_descriptions_omit_operational_claims() -> None:
    codex = json.loads((PACKAGE / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8"))
    descriptions = (codex["description"], codex["interface"]["shortDescription"])
    for description in descriptions:
        assert all(term not in description.lower() for term in ("scan", "revoc", "revoke", "verif"))
