"""Executable acceptance scenarios for versioned SOC case reports."""

import sys
from copy import deepcopy
from pathlib import Path

from pytest_bdd import given, scenarios, then, when

ROOT = Path(__file__).resolve().parents[2]
PLUGIN = ROOT / "plugins/detection-hunting/soc-investigation-workbench"
sys.path.insert(0, str(PLUGIN))
sys.path.insert(0, str(ROOT / "tests"))

from investigationwb.reports import TEMPLATE_VERSIONS, build_report, render_json, render_markdown  # noqa: E402
from test_soc_case_reports import report_input, snapshot  # noqa: E402

scenarios("../../specs/features/soc_case_reports.feature")


@given("a redacted report input with complete and unavailable source coverage", target_fixture="state")
def redacted_input():
    return {"snapshot": snapshot()}


@given("a validated versioned SOC report", target_fixture="state")
def versioned_report():
    return {"snapshot": snapshot(), "report": build_report(snapshot(), **report_input())}


@given("report input containing a sensitive field and credential-like text", target_fixture="state")
def sensitive_input():
    supplied = snapshot()
    supplied["claims"][0]["customer_email"] = "person@example.invalid"
    supplied["limitations"].append("api_key=super-secret was supplied")
    return {"snapshot": supplied, "secrets": ["person@example.invalid", "super-secret"]}


@when("I build and render the default investigation brief twice")
def render_brief_twice(state):
    state["first"] = build_report(state["snapshot"], **report_input())
    state["second"] = build_report(deepcopy(state["snapshot"]), **report_input())
    state["markdown"] = [render_markdown(state["first"]), render_markdown(state["second"])]


@when("I render every supported report template")
def render_templates(state):
    state["presentations"] = {
        template_id: (
            render_markdown(state["report"], template_id=template_id),
            render_json(state["report"], template_id=template_id),
        )
        for template_id in TEMPLATE_VERSIONS
    }


@when("I rebuild it with a new case revision and evidence snapshot")
def revise_report(state):
    changed = deepcopy(state["snapshot"])
    changed["revision"] += 1
    changed["case_digest"] = "d" * 64
    changed["evidence"]["observation_refs"].append("e" * 64)
    state["revised"] = build_report(changed, previous_report=state["report"], **report_input())
    state["follow_up"] = render_markdown(state["revised"], template_id="follow-up-retest")


@when("I build deterministic Markdown and JSON exports")
def render_redacted(state):
    state["report"] = build_report(state["snapshot"], **report_input())
    state["exports"] = render_markdown(state["report"]) + render_json(state["report"])


@then("both Markdown exports are byte identical")
def identical_markdown(state):
    assert state["markdown"][0] == state["markdown"][1]


@then("the report links every factual claim to opaque evidence references")
def factual_claim_refs(state):
    assert all(claim["supporting_refs"] for claim in state["first"]["claims"] if claim["status"] != "unknown")


@then("every presentation has the same report ID revision and claims")
def same_findings(state):
    assert state["report"]["revision"] == 1
    assert state["report"]["claims"] == build_report(state["snapshot"], **report_input())["claims"]


@then("each presentation identifies its template ID and version")
def versioned_templates(state):
    for template_id, (markdown, exported) in state["presentations"].items():
        assert f"`{template_id}` version 1" in markdown
        assert f'"id":"{template_id}"' in exported


@then("the report ID is unchanged and the revision increases")
def identity_and_revision(state):
    assert state["revised"]["report_id"] == state["report"]["report_id"]
    assert state["revised"]["revision"] == state["report"]["revision"] + 1


@then("the follow-up presentation names its baseline and deterministic changes")
def baseline_and_changes(state):
    assert "Baseline revision: 1" in state["follow_up"]
    assert "- case revision" in state["follow_up"]
    assert "- evidence snapshot" in state["follow_up"]


@then("neither export contains the sensitive values")
def no_secrets(state):
    assert all(secret not in state["exports"] for secret in state["secrets"])


@then("the report records which input paths were redacted")
def redaction_paths(state):
    assert state["report"]["redaction"]["paths"]
