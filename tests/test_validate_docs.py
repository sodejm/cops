"""Regression checks for catalog-backed public documentation claims."""

from __future__ import annotations

import json

from scripts.agent import validate_docs


def test_catalog_counts_reject_stale_public_claims(tmp_path, monkeypatch):
    monkeypatch.setattr(validate_docs, "ROOT", tmp_path)
    monkeypatch.setattr(validate_docs, "DOCS_DIR", tmp_path / "docs")
    (tmp_path / "catalog").mkdir()
    (tmp_path / "agents").mkdir()
    (tmp_path / "docs").mkdir()
    (tmp_path / "catalog/plugins.json").write_text(json.dumps({"plugins": [{}, {}]}))
    (tmp_path / "agents/registry.json").write_text(json.dumps({"specialists": [{}]}))
    (tmp_path / "catalog/scenarios.json").write_text(json.dumps({"scenarios": [{}]}))
    (tmp_path / "README.md").write_text(
        "Explore 13 Plugins. Audit all 63 capabilities (18 specialists, 32 scenarios).\n"
        "Currently 0 capabilities claim live-validated.\n"
    )

    errors: list[str] = []
    validate_docs.validate_catalog_counts(errors)

    assert len(errors) == 4
    assert all(error.startswith("README.md:1:") for error in errors)
    assert any("advertises 13 plugins; canonical catalog has 2" in error for error in errors)
    assert any("advertises 63 capabilities; canonical catalog has 4" in error for error in errors)


def test_plugin_coverage_requires_public_tables(tmp_path, monkeypatch):
    monkeypatch.setattr(validate_docs, "ROOT", tmp_path)
    monkeypatch.setattr(validate_docs, "DOCS_DIR", tmp_path / "docs")
    (tmp_path / "catalog").mkdir()
    (tmp_path / "docs").mkdir()
    (tmp_path / "catalog/plugins.json").write_text(
        json.dumps({"plugins": [{"id": "one-plugin"}, {"id": "new-plugin"}]})
    )
    (tmp_path / "README.md").write_text("one-plugin\n")
    (tmp_path / "docs/CAPABILITIES.md").write_text("one-plugin\n")
    (tmp_path / "docs/plugin-guide.md").write_text("one-plugin\nnew-plugin\n")
    (tmp_path / "docs/index.md").write_text("one-plugin\n")

    errors: list[str] = []
    validate_docs.validate_plugin_coverage(errors)

    assert errors == [
        "README.md does not document catalog plugin: new-plugin",
        "docs/CAPABILITIES.md does not document catalog plugin: new-plugin",
        "docs/index.md does not document catalog plugin: new-plugin",
    ]


def write_qualification_docs(tmp_path, monkeypatch):
    monkeypatch.setattr(validate_docs, "ROOT", tmp_path)
    monkeypatch.setattr(validate_docs, "DOCS_DIR", tmp_path / "docs")
    (tmp_path / "catalog").mkdir()
    (tmp_path / "docs").mkdir()
    package = tmp_path / "plugins/testing/one-plugin"
    (package / "docs").mkdir(parents=True)
    (tmp_path / "catalog/plugins.json").write_text(
        json.dumps({"plugins": [{"id": "one-plugin", "path": "plugins/testing/one-plugin"}]})
    )
    (package / "package.json").write_text(json.dumps({"maturity": "experimental"}))
    (package / "README.md").write_text(
        "[Verify](docs/VERIFICATION.md)\n[Run](docs/PLAYBOOK.md)\n"
        "## Usage and playback\nRun the offline fixture.\n"
        "## Design and data flow\n"
        "| Artifact | Purpose | Producer | Consumer | Validation |\n"
        "|---|---|---|---|---|\n"
        "| Input | Bounds the case | Operator | Runner | Schema check |\n"
        "| Report | Records results | Runner | Reviewer | Semantic assertions |\n"
    )
    (package / "docs/PLAYBOOK.md").write_text("```bash\npython3 -m cops demo one-plugin\n```\n")
    (tmp_path / "docs/plugin-playbacks.md").write_text("[Run](../plugins/testing/one-plugin/docs/PLAYBOOK.md)\n")
    (package / "docs/VERIFICATION.md").write_text(
        "## Scope and prerequisites\n"
        "## Baseline checks\n"
        "```bash\n"
        "python3 -m cops info one-plugin\n"
        "python3 -m cops demo one-plugin\n"
        "python3 -m cops check one-plugin\n"
        "```\n"
        "## End-to-end exercise\n"
        "## Acceptance criteria\n"
        "## Failure and recovery\n"
        "## Host exercise\n"
        "## Record and promote\n"
    )
    (tmp_path / "docs/plugin-verification.md").write_text(
        "[Verify](https://github.com/sodejm/cops/blob/main/plugins/testing/one-plugin/docs/VERIFICATION.md)\n"
    )
    badge = '<span class="badge badge-experimental">Experimental</span>'
    table = f"| `one-plugin` | {badge} |\n"
    (tmp_path / "README.md").write_text(table)
    (tmp_path / "docs/CAPABILITIES.md").write_text("| `one-plugin` | **Experimental** |\n")
    (tmp_path / "docs/plugin-guide.md").write_text(
        table + f"\n#### One plugin\n- **Maturity**: {badge}\n"
        "- **Playbook**: `plugins/testing/one-plugin/docs/PLAYBOOK.md`\n"
    )
    (tmp_path / "docs/index.md").write_text(f'<a href="plugin-guide.html#one-plugin">One plugin</a> {badge}\n')
    return package


def test_verification_and_maturity_accept_complete_catalog_docs(tmp_path, monkeypatch):
    write_qualification_docs(tmp_path, monkeypatch)

    errors: list[str] = []
    validate_docs.validate_plugin_verification(errors)
    validate_docs.validate_public_maturity(errors)

    assert errors == []


def test_verification_accepts_virtualenv_python_command(tmp_path, monkeypatch):
    package = write_qualification_docs(tmp_path, monkeypatch)
    playbook = package / "docs/VERIFICATION.md"
    playbook.write_text(playbook.read_text().replace("python3 -m cops", "python -m cops"))

    errors: list[str] = []
    validate_docs.validate_plugin_verification(errors)

    assert errors == []


def test_verification_requires_each_catalog_playbook(tmp_path, monkeypatch):
    package = write_qualification_docs(tmp_path, monkeypatch)
    (package / "docs/VERIFICATION.md").unlink()

    errors: list[str] = []
    validate_docs.validate_plugin_verification(errors)

    assert errors == [
        "one-plugin: missing end-to-end verification playbook: plugins/testing/one-plugin/docs/VERIFICATION.md"
    ]


def test_verification_requires_run_recovery_and_discovery_instructions(tmp_path, monkeypatch):
    package = write_qualification_docs(tmp_path, monkeypatch)
    playbook = package / "docs/VERIFICATION.md"
    playbook.write_text(
        playbook.read_text()
        .replace("## Failure and recovery", "## Other")
        .replace("python3 -m cops check one-plugin", "python3 -m cops check other-plugin")
    )
    (package / "README.md").write_text("Verification is available.\n")
    (tmp_path / "docs/plugin-verification.md").write_text("one-plugin\n")

    errors: list[str] = []
    validate_docs.validate_plugin_verification(errors)

    assert len(errors) == 4
    assert any("missing section: Failure and recovery" in error for error in errors)
    assert any("missing baseline command: python -m cops check one-plugin" in error for error in errors)
    assert any("README.md must link to docs/VERIFICATION.md" in error for error in errors)
    assert any("verification index must link" in error for error in errors)


def test_verification_discovery_ignores_links_inside_fences(tmp_path, monkeypatch):
    package = write_qualification_docs(tmp_path, monkeypatch)
    (package / "README.md").write_text("```markdown\n[Verify](docs/VERIFICATION.md)\n```\n")
    (tmp_path / "docs/plugin-verification.md").write_text(
        "```markdown\n[Verify](../plugins/testing/one-plugin/docs/VERIFICATION.md)\n```\n"
    )

    errors: list[str] = []
    validate_docs.validate_plugin_verification(errors)

    assert errors == [
        "one-plugin: README.md must link to docs/VERIFICATION.md",
        "one-plugin: verification index must link to plugins/testing/one-plugin/docs/VERIFICATION.md",
    ]


def test_public_maturity_rejects_stale_tables_details_and_cards(tmp_path, monkeypatch):
    write_qualification_docs(tmp_path, monkeypatch)
    for relative in ("README.md", "docs/CAPABILITIES.md", "docs/plugin-guide.md", "docs/index.md"):
        path = tmp_path / relative
        path.write_text(path.read_text().replace("experimental", "beta").replace("Experimental", "Beta"))

    errors: list[str] = []
    validate_docs.validate_public_maturity(errors)

    assert len(errors) == 5
    assert all("one-plugin" in error and "manifest is experimental" in error for error in errors)
    assert any("detailed maturity" in error for error in errors)


def test_public_maturity_checks_visible_badge_text(tmp_path, monkeypatch):
    write_qualification_docs(tmp_path, monkeypatch)
    path = tmp_path / "README.md"
    path.write_text(path.read_text().replace(">Experimental<", ">Stable<"))

    errors: list[str] = []
    validate_docs.validate_public_maturity(errors)

    assert len(errors) == 1
    assert "badge text" in errors[0]


def test_public_maturity_requires_tables_and_detailed_labels(tmp_path, monkeypatch):
    write_qualification_docs(tmp_path, monkeypatch)
    (tmp_path / "docs/CAPABILITIES.md").write_text("one-plugin is included.\n")
    path = tmp_path / "docs/plugin-guide.md"
    path.write_text(path.read_text().replace("- **Maturity**:", "- **Notes**:"))

    errors: list[str] = []
    validate_docs.validate_public_maturity(errors)

    assert len(errors) == 2
    assert any("missing maturity table row" in error for error in errors)
    assert any("missing detailed maturity" in error for error in errors)


def test_public_maturity_ignores_examples_and_multi_plugin_cards(tmp_path, monkeypatch):
    write_qualification_docs(tmp_path, monkeypatch)
    path = tmp_path / "README.md"
    path.write_text(path.read_text() + "\n```markdown\n| `one-plugin` | **Stable** |\n```\n")
    catalog = tmp_path / "catalog/plugins.json"
    entries = json.loads(catalog.read_text())
    entries["plugins"].append({"id": "two-plugin", "path": "plugins/testing/two-plugin"})
    catalog.write_text(json.dumps(entries))
    package = tmp_path / "plugins/testing/two-plugin"
    package.mkdir()
    (package / "package.json").write_text(json.dumps({"maturity": "beta"}))
    for relative in ("README.md", "docs/CAPABILITIES.md", "docs/plugin-guide.md"):
        path = tmp_path / relative
        path.write_text(path.read_text() + "| `two-plugin` | **Beta** |\n")
    path = tmp_path / "docs/plugin-guide.md"
    path.write_text(
        path.read_text() + "\n#### Two plugin\n- **Maturity**: **Beta**\n"
        "- **Playbook**: `plugins/testing/two-plugin/docs/PLAYBOOK.md`\n"
    )
    path = tmp_path / "docs/index.md"
    path.write_text(
        path.read_text() + '<a href="plugin-guide.html#one-plugin">One</a>'
        '<a href="plugin-guide.html#two-plugin">Two</a>'
        '<span class="badge badge-stable">Stable</span>\n'
    )

    errors: list[str] = []
    validate_docs.validate_public_maturity(errors)

    assert errors == []


def test_internal_links_include_plugin_verification_playbooks(tmp_path, monkeypatch):
    package = write_qualification_docs(tmp_path, monkeypatch)
    path = package / "docs/VERIFICATION.md"
    path.write_text(path.read_text() + "[Missing](missing.md)\n")
    line_number = len(path.read_text().splitlines())

    errors: list[str] = []
    validate_docs.validate_internal_links(errors)

    assert errors == [
        f"plugins/testing/one-plugin/docs/VERIFICATION.md:{line_number}: Broken relative link to: missing.md"
    ]


def test_playback_contract_accepts_catalog_documentation(tmp_path, monkeypatch):
    write_qualification_docs(tmp_path, monkeypatch)
    errors: list[str] = []
    validate_docs.validate_plugin_playbacks(errors)
    assert errors == []


def test_playback_contract_requires_playbook_and_discovery(tmp_path, monkeypatch):
    package = write_qualification_docs(tmp_path, monkeypatch)
    (package / "docs/PLAYBOOK.md").unlink()
    readme = package / "README.md"
    readme.write_text(readme.read_text().replace("[Run](docs/PLAYBOOK.md)\n", ""))
    errors: list[str] = []
    validate_docs.validate_plugin_playbacks(errors)
    assert errors == [
        "one-plugin: README.md must link to docs/PLAYBOOK.md",
        "one-plugin: missing docs/PLAYBOOK.md",
    ]


def test_playback_contract_rejects_wrong_command_and_unlinked_index(tmp_path, monkeypatch):
    package = write_qualification_docs(tmp_path, monkeypatch)
    (package / "docs/PLAYBOOK.md").write_text("python3 -m cops demo different-plugin\n")
    (tmp_path / "docs/plugin-playbacks.md").write_text("one-plugin\n")
    errors: list[str] = []
    validate_docs.validate_plugin_playbacks(errors)
    assert errors == [
        "one-plugin: PLAYBOOK.md must include its runnable cops demo command",
        "one-plugin: playback index must link to docs/PLAYBOOK.md",
    ]


def test_playback_discovery_ignores_links_inside_fences(tmp_path, monkeypatch):
    package = write_qualification_docs(tmp_path, monkeypatch)
    readme = package / "README.md"
    readme.write_text(
        readme.read_text().replace(
            "[Run](docs/PLAYBOOK.md)",
            "```markdown\n[Run](docs/PLAYBOOK.md)\n```",
        )
    )
    (tmp_path / "docs/plugin-playbacks.md").write_text(
        "```markdown\n[Run](../plugins/testing/one-plugin/docs/PLAYBOOK.md)\n```\n"
    )

    errors: list[str] = []
    validate_docs.validate_plugin_playbacks(errors)

    assert errors == [
        "one-plugin: README.md must link to docs/PLAYBOOK.md",
        "one-plugin: playback index must link to docs/PLAYBOOK.md",
    ]


def test_playback_contract_requires_usage_design_and_substantive_schema_table(tmp_path, monkeypatch):
    package = write_qualification_docs(tmp_path, monkeypatch)
    (package / "README.md").write_text(
        "[Verify](docs/VERIFICATION.md)\n[Run](docs/PLAYBOOK.md)\n"
        "## Notes\n"
        "| Artifact | Purpose | Producer | Consumer |\n"
        "|---|---|---|---|\n"
        "| Input | Bounds the case | Operator | Runner |\n"
    )

    errors: list[str] = []
    validate_docs.validate_plugin_playbacks(errors)

    assert errors == [
        "one-plugin: README.md must include a usage section",
        "one-plugin: README.md must include a design or data-flow section",
        "one-plugin: README.md must include a substantive data-contract table covering "
        "artifact, purpose, producer, consumer, and validation",
    ]


def test_playback_contract_accepts_alternative_headings_and_combined_table_columns(tmp_path, monkeypatch):
    package = write_qualification_docs(tmp_path, monkeypatch)
    readme = package / "README.md"
    readme.write_text(
        readme.read_text()
        .replace("## Usage and playback", "## Operator workflow")
        .replace("## Design and data flow", "## Data contracts and flow")
        .replace(
            "| Artifact | Purpose | Producer | Consumer | Validation |\n"
            "|---|---|---|---|---|\n"
            "| Input | Bounds the case | Operator | Runner | Schema check |\n"
            "| Report | Records results | Runner | Reviewer | Semantic assertions |",
            "| Record or field | Purpose and producer | Consumer and validation |\n"
            "|---|---|---|\n"
            "| Input | Operator supplies scope | Runner rejects invalid scope |\n"
            "| Report | Runner records results | Reviewer checks semantic assertions |",
        )
    )

    errors: list[str] = []
    validate_docs.validate_plugin_playbacks(errors)

    assert errors == []


def test_playback_contract_accepts_start_here_as_usage_heading(tmp_path, monkeypatch):
    package = write_qualification_docs(tmp_path, monkeypatch)
    readme = package / "README.md"
    readme.write_text(readme.read_text().replace("## Usage and playback", "## Start here"))

    errors: list[str] = []
    validate_docs.validate_plugin_playbacks(errors)

    assert errors == []


def test_internal_links_include_package_readme_and_practitioner_playbook(tmp_path, monkeypatch):
    package = write_qualification_docs(tmp_path, monkeypatch)
    for relative in ("README.md", "docs/PLAYBOOK.md"):
        path = package / relative
        path.write_text(path.read_text() + "[Missing](absent.md)\n")
    errors: list[str] = []
    validate_docs.validate_internal_links(errors)
    assert len(errors) == 2
    assert all("Broken relative link to: absent.md" in error for error in errors)


_DECEMBER_18_REPLAYS = (
    ("detection-quality", "Detection Quality", "762d6d9d942c9dd2ba92b75cfea57e98661b57a9"),
    ("soc-investigation", "SOC Investigation", "762d6d9d942c9dd2ba92b75cfea57e98661b57a9"),
)


_DECEMBER_18_RECORDS = (
    *_DECEMBER_18_REPLAYS,
    ("detection-quality", "Detection Quality", "8cde0002ad2b4557f6842f75cf1d5e2da79324a5"),
    ("soc-investigation", "SOC Investigation", "8cde0002ad2b4557f6842f75cf1d5e2da79324a5"),
    ("exposure-triage", "Exposure Triage", "f464c54c49523c100f2f5f9a16ecc5d8cb4c0f0d"),
)


def test_release_workbench_links_identify_the_reviewed_revision():
    """Follow the public index to each dated record and check its tested revision."""
    docs = validate_docs.ROOT / "docs"
    page = docs / "verification/v0.1.0.md"
    assert "(verification/v0.1.0.md)" in (docs / "index.md").read_text(encoding="utf-8")
    results = page.read_text(encoding="utf-8").split("### Workbench results on 18 December\n", 1)
    assert len(results) == 2
    table = results[1].split("\n#", 1)[0]
    for package, title, revision in _DECEMBER_18_RECORDS:
        path = f"{package}-workbench/2026-12-18-{revision[:8]}.md"
        assert f"[{title}]({path})" in table
        content = (page.parent / path).read_text(encoding="utf-8")
        assert f"# {title}" in content
        assert f"`{revision}`" in content


def test_partial_workbench_records_keep_independent_review_open():
    """Distinguish the archived, partial checks from any later qualification."""
    root = validate_docs.ROOT / "docs/verification"
    for package, _, revision in _DECEMBER_18_RECORDS:
        path = root / f"{package}-workbench/2026-12-18-{revision[:8]}.md"
        content = path.read_text(encoding="utf-8")
        assert "**Beta.**" in content
        if package == "exposure-triage":
            assert "The comparison examined existing documents only." in content
            assert "No new package run" in content and "second-operator repeat" in content
        else:
            assert "| Fresh repeat and second operator | blocked |" in content
            assert "## Review decision\n\n**Pending.**" in content


def test_replay_records_keep_client_results_separate_from_commands():
    """Readers can find the failed interpretation checks and their recorded inputs."""
    root = validate_docs.ROOT / "docs/verification"
    for package, _, revision in _DECEMBER_18_REPLAYS:
        page = root / f"{package}-workbench/2026-12-18-{revision[:8]}.md"
        text = page.read_text(encoding="utf-8")
        assert "`0ae84130b0e3c6f3c0bc1db70a6b3f1968d1d18507bb82edf440c500a9f7c3e9`" in text
        assert "`33b00d9bc7848807042e23361f77d2e194e18cd22d099806760a26bc66d83456`" in text
        reading = text.split("## Reading the saved reports", 1)[1].split("\n## ", 1)[0]
        assert "local model" in reading
        assert "tool calls" in reading
        score = "3/10" if package == "soc-investigation" else "21/28"
        for source in ("Direct", "Codex", "OpenCode"):
            assert f"| {source} | {score} | Fail |" in reading
        if package == "soc-investigation":
            assert "approval scope" in reading
            assert "integrity" in reading
        else:
            assert "seven SPL" in reading
            assert "15 evaluated" in text
            assert "suite exited 1" in text


def test_repeat_records_separate_runs_without_replacing_an_existing_record():
    """Check the documented branch and file conventions without running pasted shell code."""
    guide = (validate_docs.ROOT / "docs/plugin-verification.md").read_text(encoding="utf-8")
    prepare, record = guide.split("## Record the run", 1)
    assert "RUN_ID=$(python3" in prepare
    assert '"codex/qualify-${PLUGIN_ID:?}-${RUN_ID:?}" origin/HEAD &&' in record
    assert '/${RUN_DATE:?}-${TESTED_SHORT_REVISION:?}-$RUN_ID.md"' in record
    assert 'record.open("xb")' in record
    assert (validate_docs.ROOT / "docs/templates/PLUGIN_VERIFICATION_RECORD.md").is_file()


def test_mailbox_comparison_follows_the_supplied_case_and_gap():
    """Match the Markdown gap row to the bundled result and the saved report name."""
    package = validate_docs.ROOT / "plugins/detection-hunting/soc-investigation-workbench"
    guide = (package / "docs/VERIFICATION.md").read_text(encoding="utf-8")
    check = guide.split("### Check an independent mailbox gap", 1)[1].split("\n## ", 1)[0]
    case = json.loads((package / "examples/case.json").read_bytes())
    gap = json.loads((package / "examples/mailbox-gap.json").read_bytes())
    row = " | ".join(f"`{gap[key]}`" for key in ("step_id", "outcome", "coverage"))
    assert f"| {row} |" in check
    assert f"| **Case ID** | `{case['id']}` |" in check
    assert '> "$COPS_SOC_RUN/mailbox-report.json"' in check
    assert 'run / "mailbox-report.json"' in check
    assert 'report["snapshot_hash"] == handoff["snapshot_hash"] == digest' in check


def test_detection_quality_trials_start_with_matched_populated_events():
    """Verify that each documented negative trial changes a real positive fixture."""
    package = validate_docs.ROOT / "plugins/detection-hunting/detection-quality-workbench"
    guide = (package / "docs/VERIFICATION.md").read_text(encoding="utf-8")
    assert guide.index("### Prepare an independent comparison") < guide.index("## Baseline checks")
    section = guide.split("### v0.1.0 supplied-artifact qualification", 1)[1]
    commands, clients = section.split("The installed command examples", 1)
    kql = "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN"
    spl = "RULE-SPL-DEFENDER-POWERSHELL-EXEC"
    for rule, name, field, instructions in (
        (kql, "CASE-POS-01", "IPAddress", commands),
        (spl, "CASE-SPL-POS-02", "Computer", commands),
        (spl, "CASE-SPL-BND-NO-SUPPRESSION", "User", commands),
        (kql, "CASE-POS-01", "IPAddress", clients),
        (spl, "CASE-SPL-POS-01", "Computer", clients),
        (kql, "CASE-WINDOW-LOWER-BOUND", "IPAddress", clients),
    ):
        assert f"`{name}`" in instructions and f"`{field}`" in instructions
        suite = json.loads((package / "fixtures" / f"{rule}.json").read_bytes())
        assert suite["target_rule_id"] == rule
        (case,) = (item for item in suite["cases"] if item["case_id"] == name)
        assert case["expected_match"] is True
        assert case["events"][0][field] is not None
    assert 'test ! -e "$FRESH/playback-summary.json"' in commands
    assert 'test ! -e "$DQ_RUN/reports/playback-summary.json"' in commands
    assert 'diff -r "$DQ_RUN/baseline" "$DQ_RUN/reports"' in commands
