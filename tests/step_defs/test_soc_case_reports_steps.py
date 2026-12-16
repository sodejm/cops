"""Executable acceptance scenarios for versioned SOC case reports."""

import json
import re
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

from pytest_bdd import given, parsers, scenarios, then, when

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
        version = TEMPLATE_VERSIONS[template_id]
        assert f"`{template_id}` version {version}" in markdown
        payload = json.loads(exported)
        assert payload["template"] == payload["report"]["template"] == {"id": template_id, "version": version}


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


@given("the redacted Entra fixture with conflicting sign-in observations", target_fixture="state")
def entra_fixture(tmp_path):
    return {
        "fixture": ROOT / "tests/fixtures/soc_case/redacted_entra_conflict.json",
        "output": tmp_path / "case-review",
    }


@when("I ask about the sign-in with the export and a new output directory")
def ask_about_sign_in(state):
    state["response"] = run_signin_ask(state, "Was this sign-in unusual?")


@when("I describe the complete export and ask about unusual activity without repeating the record type")
def ask_about_complete_export(state):
    state["response"] = run_signin_ask(state, "The export has all the records. Does anything look unusual?")


def run_signin_ask(state, query, *, reply=None, clarify=False):
    guard = """
import sys
pause = sys.argv[1] == "pause"
export = sys.argv[sys.argv.index("--entra-export") + 1]
def deny_external_activity(event, args):
    if event == "open" and pause and str(args[0]) == export:
        raise RuntimeError("export opened before clarification")
    if event.startswith(("socket.", "subprocess.", "urllib.", "http.client.")) or event in {"os.system", "os.posix_spawn"}:
        raise RuntimeError("offline boundary violated")
sys.addaudithook(deny_external_activity)
from cops.cli import main
raise SystemExit(main(sys.argv[2:]))
"""
    response = subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            guard,
            "pause" if clarify else "assess",
            "ask",
            query,
            *(["--reply", reply] if reply else []),
            "--entra-export",
            str(state["fixture"]),
            "--output",
            str(state["output"]),
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert response.returncode == (2 if clarify else 0), response.stderr
    assert not response.stderr
    return json.loads(response.stdout)


@when("I ask whether to assess sign-ins on one device or across the file")
def request_device_scope(state):
    state["query"] = "Do any logins look strange? Should we use a specific device or the whole file?"
    state["pause"] = run_signin_ask(state, state["query"], clarify=True)


@when("I ask about suspicious sign-ins and say the account scope is still undecided")
def request_account_scope(state):
    state["query"] = "Are these sign-ins suspicious? We haven't decided which accounts to include."
    state["pause"] = run_signin_ask(state, state["query"], clarify=True)


@then(parsers.parse("I receive one {topic} scope question without reading or saving records"))
def confirm_scope(state, topic):
    result = state["pause"]
    assert result["status"] == "clarification_required"
    assert result["message"].count("?") == 1
    assert topic in result["question"] and "entire export" in result["question"]
    assert not state["output"].exists()


@when("I explicitly request an assessment of every sign-in in the file")
def request_full_scope(state):
    state["response"] = run_signin_ask(state, state["query"], reply="Look at every login and tell me if any seem odd.")


@when("I explicitly include every account in the original export")
def request_inherited_review(state):
    state["response"] = run_signin_ask(state, state["query"], reply="Include every account in the original export.")


@then("the first response includes the unresolved investigation brief")
def ask_returns_brief(state):
    result = state["response"]
    assert result["status"] == "written"
    assert re.fullmatch(r"case-[0-9a-f]{32}", result["brief"]["case_id"])
    assert "Unresolved." in result["answer"]
    assert "investigation-brief" in result["answer"]
    assert "entra-device`: unavailable" in result["answer"]


@then("the case revision, report, and lifecycle handoffs are saved locally")
def ask_saves_artifacts(state):
    result = state["response"]
    case = Path(result["case_path"])
    assert case.parent == state["output"] / "case"
    assert json.loads(case.read_text())["case_digest"] == result["case_digest"]
    report_paths = [Path(path) for path in result["report_export"]["paths"]]
    assert all(path.is_file() and path.parent == state["output"] / "reports" for path in report_paths)
    markdown = next(path for path in report_paths if path.suffix == ".md")
    assert markdown.read_text() == result["answer"]
    assert len(result["handoffs"]) == 6
    for handoff in result["handoffs"]:
        for artifact in map(Path, handoff["paths"]):
            assert artifact.is_file() and artifact.parent == state["output"] / "handoffs"
