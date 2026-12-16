"""Exercise copied SOC payloads outside the checkout with all egress denied."""

import copy
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from cops.pack_soc import SPECS

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {spec["source_skill"]: spec for spec in SPECS}
GUARD = """import runpy, sys
sys.dont_write_bytecode = True
def deny(event, args):
    if event.startswith(("socket.", "subprocess.", "urllib.", "http.client.")) or event in {"os.system", "os.posix_spawn"}:
        raise RuntimeError("offline boundary violated")
sys.addaudithook(deny)
launcher = sys.argv.pop(1)
sys.argv[0] = launcher
runpy.run_path(launcher, run_name="__main__")
"""


@pytest.fixture
def installed(tmp_path):
    for spec in SPECS:
        package = ROOT / "plugins" / spec["category"] / spec["plugin_id"]
        skill = tmp_path / spec["source_skill"]
        for source, relative in [
            *((package / path, path) for path in spec["assets"]),
            *((ROOT / path, target) for path, target in spec["extra_assets"].items()),
        ]:
            destination = skill / "assets" / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            if source.is_dir():
                shutil.copytree(source, destination)
            else:
                shutil.copyfile(source, destination)
        (skill / "scripts").mkdir()
        (skill / "scripts/run.py").write_text(spec["launcher"])
        (skill / "workflow.md").write_text(spec["workflow"])
    (tmp_path / "guard.py").write_text(GUARD)
    return tmp_path


def run(installed, name, *arguments):
    return subprocess.run(
        [sys.executable, "-I", str(installed / "guard.py"), str(installed / name / "scripts/run.py"), *arguments],
        cwd=installed,
        capture_output=True,
        text=True,
        timeout=10,
        env={**os.environ, "PYTHONPATH": "", "PYTHONDONTWRITEBYTECODE": "1"},
    )


def successful(result):
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    return json.loads(result.stdout)


def write_input(installed, value, name="local.json"):
    path = installed / name
    path.write_text(json.dumps(value))
    return str(path)


def case(installed):
    return json.loads((installed / "soc-investigation-planning/assets/examples/case.json").read_text())


def inventory(installed):
    return json.loads((installed / "ad-inventory-and-paths/assets/fixtures/inventory.json").read_text())


def plan():
    value = {
        "schema": "cops.ir-plan/v1",
        "action": "isolate-host",
        "tenant": "tenant-alias",
        "target": "host-alias",
        "parameters": {},
        "expected_state": "active",
        "desired_state": "isolated",
        "expires_at": "2099-01-01T00:00:00Z",
        "nonce": "nonce-alias",
        "approver_assertion": "approver-alias",
    }
    value["plan_hash"] = hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()
    return value


def claims():
    claim = {
        "source": "misp",
        "assertion": "malicious",
        "observed_at": None,
        "retrieved_at": "2026-01-01T00:00:00Z",
        "sharing_restrictions": ["unknown"],
        "confidence": None,
        "expires_at": None,
        "provenance": "private-provenance-must-not-appear",
    }
    return {
        "schema": "cops.ti-claim-review/v1",
        "indicator_digest": "a" * 64,
        "partial": True,
        "claims": [
            claim,
            {
                **claim,
                "source": "taxii",
                "assertion": "context",
                "confidence": 72,
                "expires_at": "2026-01-02T00:00:00Z",
            },
        ],
    }


@pytest.mark.parametrize("name", SOURCES)
def test_every_copied_payload_help_demo_offline_and_unchanged(installed, name):
    before = {p.relative_to(installed): p.read_bytes() for p in installed.rglob("*") if p.is_file()}
    help_result = run(installed, name, "--help")
    assert help_result.returncode == 0
    assert "Offline saved-evidence review" in help_result.stdout
    if name != "soc-investigation-review":
        assert "case-start" not in help_result.stdout
        assert "case-followup" not in help_result.stdout
    assert successful(run(installed, name, "demo"))
    after = {p.relative_to(installed): p.read_bytes() for p in installed.rglob("*") if p.is_file()}
    assert before == after


def test_soc_real_input_and_shared_evaluator(installed):
    path = write_input(installed, case(installed))
    assert successful(run(installed, "soc-investigation-planning", "validate", path))["status"] == "valid"
    next_steps = successful(run(installed, "soc-investigation-planning", "next", path))
    report = successful(run(installed, "soc-investigation-review", "report", path))
    assert report["next"] == next_steps
    assert "not independent evaluators" in SOURCES["soc-investigation-review"]["workflow"]


def test_installed_soc_template_help_distinguishes_replay(installed):
    skill = "soc-investigation-review"
    root = run(installed, skill, "--help")
    assert root.returncode == 0
    assert "{demo,report}" in root.stdout
    root_help = " ".join(root.stdout.split())
    assert "case-start --help" in root_help
    assert "case-followup --help" in root_help

    start = run(installed, skill, "case-start", "--help")
    follow = run(installed, skill, "case-followup", "--help")
    assert start.returncode == follow.returncode == 0
    assert "The default is an investigation brief." in " ".join(start.stdout.split())
    help_text = " ".join(follow.stdout.split())
    assert "Reuse the saved view for unchanged evidence." in help_text
    assert "New evidence defaults to an investigation brief." in help_text


def test_installed_soc_case_to_versioned_report_offline(installed):
    skill = "soc-investigation-review"
    export = installed / skill / "assets/fixtures/redacted_entra_conflict.json"
    case_dir = installed / "case-revisions"
    report_dir = installed / "case-reports"
    start_args = (
        "case-start",
        "--question",
        "Was this sign-in unusual?",
        "--entra-export",
        str(export),
        "--case-id",
        "case-a",
        "--case-dir",
        str(case_dir),
    )
    started = successful(run(installed, skill, *start_args))
    assert started["status"] == "written"
    assert successful(run(installed, skill, *start_args))["status"] == "unchanged"
    case_path = Path(started["case_path"])
    assert case_path.is_file()
    handoff_dir = installed / "case-handoffs"
    handoff_args = (
        "case-handoff",
        str(case_path),
        "--template",
        "shift-resume/v1",
        "--producing-role",
        "soc-analyst",
        "--receiving-role",
        "incident-reviewer",
        "--next-owner",
        "review-queue",
        "--out-dir",
        str(handoff_dir),
    )
    handoff = successful(run(installed, skill, *handoff_args))
    assert handoff["status"] == "written"
    assert successful(run(installed, skill, *handoff_args))["status"] == "unchanged"
    handoff_json = next(Path(path) for path in handoff["paths"] if path.endswith(".json"))
    assert json.loads(handoff_json.read_text())["case_digest"] == started["case_digest"]
    bad_template = run(installed, skill, *handoff_args[:3], "shift-resume/v2", *handoff_args[4:])
    assert bad_template.returncode == 2 and not bad_template.stdout
    assert "version" in json.loads(bad_template.stderr)["message"]
    assert len(list(handoff_dir.iterdir())) == 2
    report_args = (
        "case-report",
        str(case_path),
        "--question",
        "Was this sign-in unusual?",
        "--disposition",
        "Unresolved pending device evidence",
        "--confidence",
        "unknown",
        "--confidence-basis",
        "Device coverage is unavailable",
        "--next-action",
        "Review device evidence",
        "--out-dir",
        str(report_dir),
    )
    first = successful(run(installed, skill, *report_args))
    assert first["status"] == "written" and first["revision"] == 1
    assert successful(run(installed, skill, *report_args))["status"] == "unchanged"
    json_path = next(Path(path) for path in first["paths"] if path.endswith(".json"))
    markdown_path = next(Path(path) for path in first["paths"] if path.endswith(".md"))
    exported = json.loads(json_path.read_text())
    original = json_path.read_bytes()
    assert exported["report"]["case"]["digest"] == started["case_digest"]
    assert "Device coverage is unavailable" in markdown_path.read_text()
    # A different presentation of the same assessment keeps the revision and evidence.
    view_args = (
        *report_args[:-1],
        str(installed / "technical"),
        "--previous-report",
        str(json_path),
        "--template",
        "technical-assessment",
    )
    technical = successful(run(installed, skill, *view_args))
    assert technical["status"] == "written"
    presented = json.loads(next(Path(p) for p in technical["paths"] if p.endswith(".json")).read_text())
    assert presented["template"] == {"id": "technical-assessment", "version": 2}
    assert presented["report"] == {**exported["report"], "template": presented["template"]}
    assessment = next(Path(p) for p in technical["paths"] if p.endswith(".md")).read_text()
    assert "Template: `technical-assessment`" in assessment
    assert "Expected account use" in assessment and "Unexpected sign-in activity" in assessment
    assert successful(run(installed, skill, *view_args))["status"] == "unchanged"
    assert run(installed, skill, *report_args, *view_args[-4:]).returncode == 2
    assert json_path.read_bytes() == original
    second_args = (*report_args, "--previous-report", str(json_path), "--open-question", "Did the device state change?")
    second = successful(run(installed, skill, *second_args))
    assert second["status"] == "written" and second["revision"] == 2
    assert json_path.read_bytes() == original


def test_installed_soc_case_report_rejects_bad_previous_export(installed):
    skill = "soc-investigation-review"
    export = installed / skill / "assets/fixtures/redacted_entra_conflict.json"
    started = successful(
        run(
            installed,
            skill,
            "case-start",
            "--question",
            "Was this sign-in unusual?",
            "--entra-export",
            str(export),
            "--case-id",
            "case-a",
            "--case-dir",
            str(installed / "case-revisions"),
        )
    )
    wrong = installed / "wrong-report.json"
    wrong.write_text('{"schema_version":"not-a-report","report":{}}')
    result = run(
        installed,
        skill,
        "case-report",
        started["case_path"],
        "--question",
        "Was this sign-in unusual?",
        "--disposition",
        "Unresolved",
        "--confidence",
        "unknown",
        "--confidence-basis",
        "No device coverage",
        "--next-action",
        "Review device evidence",
        "--previous-report",
        str(wrong),
        "--out-dir",
        str(installed / "case-reports"),
    )
    rejected(result)
    assert not (installed / "case-reports").exists()


def test_inventory_real_input_has_counts_and_rejects_path_queries(installed):
    value = inventory(installed)
    result = successful(run(installed, "ad-inventory-and-paths", "review", write_input(installed, value)))
    assert result["mode"] == "inventory_provenance_review"
    assert result["node_counts"] and result["coverage"]
    assert all(
        status in {"complete", "partial", "unknown"} for statuses in result["coverage"].values() for status in statuses
    )
    assert "paths" not in result
    value["queries"] = [{"start": "do-not-search", "target": "do-not-select"}]
    rejected(run(installed, "ad-inventory-and-paths", "review", write_input(installed, value)))


def rejected(result):
    assert result.returncode == 2
    assert result.stdout == ""
    assert json.loads(result.stderr) == {"error": "invalid_local_evidence"}


def test_response_only_checks_saved_plan_and_current_expiry(installed):
    value = plan()
    result = successful(run(installed, "incident-response-sandbox", "review", write_input(installed, value)))
    assert result["integrity"] == "matches_content_hash"
    assert result["approval_provenance"] == "unverified_operator_assertion"
    assert "host-alias" not in json.dumps(result)
    value["target"] = "changed-alias"
    rejected(run(installed, "incident-response-sandbox", "review", write_input(installed, value)))
    value = plan()
    value["expires_at"] = "2000-01-01T00:00:00Z"
    del value["plan_hash"]
    value["plan_hash"] = hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    rejected(run(installed, "incident-response-sandbox", "review", write_input(installed, value)))


def test_saved_claims_conflicts_expiry_unknowns_and_redaction(installed):
    result = successful(
        run(
            installed,
            "threat-intelligence-enrichment",
            "review",
            write_input(installed, claims()),
            "--as-of",
            "2026-01-03T00:00:00Z",
        )
    )
    assert result["partial"] and result["conflicting_assertions"]
    assert result["claims"][0]["expiry"] == "unknown"
    assert "sharing_permissions_unknown" in result["claims"][0]["flags"]
    assert result["claims"][1]["expiry"] == "expired"
    assert "private-provenance" not in json.dumps(result)
    assets = installed / "threat-intelligence-enrichment/assets"
    assert {p.name for p in assets.iterdir()} == {"schemas", "soc_pack_review.py"}
    value = claims()
    value["claims"] = []
    empty = successful(run(installed, "threat-intelligence-enrichment", "review", write_input(installed, value)))
    assert not empty["conflicting_assertions"]
    assert any("cannot establish benignness" in item for item in empty["limitations"])


@pytest.mark.parametrize(
    "field,value",
    [
        ("source", "invented"),
        ("assertion", "benign"),
        ("retrieved_at", None),
        ("observed_at", "yesterday"),
        ("confidence", True),
        ("confidence", 101),
        ("sharing_restrictions", []),
        ("sharing_restrictions", ["unknown", "unknown"]),
        ("sharing_restrictions", ["unrecognized"]),
        ("provenance", "x" * 129),
    ],
)
def test_invalid_claims_fail_closed(installed, field, value):
    document = claims()
    document["claims"][0][field] = value
    rejected(run(installed, "threat-intelligence-enrichment", "review", write_input(installed, document)))


@pytest.mark.parametrize(
    "content",
    ['{"duplicate":1,"duplicate":2}', '{"value":NaN}', '{"value":Infinity}', "[", '"' + "x" * 1_048_576 + '"'],
    ids=["duplicate", "nan", "infinity", "truncated", "oversized"],
)
def test_bounded_json_rejects_ambiguous_and_malformed_evidence(installed, content):
    path = installed / "private-input-name.json"
    path.write_text(content)
    rejected(run(installed, "incident-response-sandbox", "review", str(path)))


def test_nonregular_and_missing_inputs_fail_without_echo(installed):
    real = Path(write_input(installed, plan()))
    symlink = installed / "private-symlink.json"
    symlink.symlink_to(real)
    for path in (symlink, installed, installed / "private-missing-name.json"):
        rejected(run(installed, "incident-response-sandbox", "review", str(path)))
    if hasattr(os, "mkfifo"):
        fifo = installed / "private-fifo.json"
        os.mkfifo(fifo)
        rejected(run(installed, "incident-response-sandbox", "review", str(fifo)))


def test_no_action_or_path_evaluators_called(installed):
    # The AD contract module is reused but its path evaluator must never be called.
    path = installed / "ad-inventory-and-paths/assets/adwb/inventory.py"
    path.write_text(
        path.read_text() + "\ndef analyze(*args, **kwargs):\n    raise RuntimeError('excluded evaluator called')\n"
    )
    assert successful(run(installed, "ad-inventory-and-paths", "review", write_input(installed, inventory(installed))))
    assets = installed / "incident-response-sandbox/assets"
    assert {p.relative_to(assets).as_posix() for p in assets.rglob("*") if p.is_file()} == {
        "soc_pack_review.py",
        "fixtures/plan.json",
    }
    for command in ("execute", "dry-run", "build-plan", "save-fixture"):
        result = run(installed, "incident-response-sandbox", command, write_input(installed, plan()))
        assert result.returncode == 2
        assert "invalid choice" in result.stderr


def test_benign_inventory_fixture_demo_equals_public_review(installed):
    path = installed / "ad-inventory-and-paths/assets/fixtures/inventory.json"
    value = json.loads(path.read_text())
    assert value["queries"] == []
    assert not any(node["protected"] for node in value["nodes"])
    assert {edge["kind"] for edge in value["edges"]} == {"member_of"}
    assert not (path.parent / "synthetic-two-forest.json").exists()
    demo = successful(run(installed, "ad-inventory-and-paths", "demo"))
    review = successful(run(installed, "ad-inventory-and-paths", "review", str(path)))
    assert demo == review
    assert review["coverage"] == {"forests": {"complete": 1}, "hosts": {"partial": 1, "unknown": 1}}


def test_static_plan_checker_matches_canonical_contract(installed):
    def load(name, path):
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    canonical = load(
        "canonical_ir", ROOT / "plugins/incident-response/incident-response-sandbox/incident_response/core.py"
    )
    static = load("static_ir", installed / "incident-response-sandbox/assets/soc_pack_review.py")
    base = plan()
    corpus = [base, {**base, "unexpected": True}]
    for field, value in (
        ("action", "revoke-session"),
        ("action", []),
        ("tenant", "bad alias"),
        ("target", "é"),
        ("nonce", ""),
        ("approver_assertion", "a" * 129),
        ("parameters", {"unknown": 1}),
        ("parameters", []),
        ("expected_state", "isolated"),
        ("desired_state", "active"),
        ("expires_at", "2000-01-01T00:00:00Z"),
        ("expires_at", "2099-01-01T00:00:00"),
        ("expires_at", None),
        ("expires_at", "invalid"),
        ("schema", "unknown"),
    ):
        value = {**base, field: value}
        body = {key: item for key, item in value.items() if key != "plan_hash"}
        value["plan_hash"] = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        ).hexdigest()
        corpus.append(value)
    revoked = {**base, "action": "revoke-session", "expected_state": "valid", "desired_state": "revoked"}
    revoked["plan_hash"] = hashlib.sha256(
        json.dumps(
            {k: v for k, v in revoked.items() if k != "plan_hash"},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode()
    ).hexdigest()
    corpus.extend([revoked, {**base, "plan_hash": "tampered"}, {**base, "plan_hash": None}, None])
    for value in corpus:
        decisions = []
        for validator in (canonical.validate_plan, static.validate_saved_plan):
            try:
                validator(copy.deepcopy(value))
                decisions.append(True)
            except ValueError:
                decisions.append(False)
        assert decisions[0] == decisions[1]
    path = installed / "incident-response-sandbox/assets/fixtures/plan.json"
    assert successful(run(installed, "incident-response-sandbox", "demo")) == successful(
        run(installed, "incident-response-sandbox", "review", str(path))
    )


def test_claim_structure_checks_track_published_schema(installed):
    from jsonschema import Draft202012Validator

    schema_path = installed / "threat-intelligence-enrichment/assets/schemas/claim.schema.json"
    schema = json.loads(schema_path.read_text())
    # Timestamp rejection is exercised above; jsonschema's date-time checker
    # requires an optional dependency absent from the repository test runtime.
    validator = Draft202012Validator(schema)
    base = claims()["claims"][0]
    corpus = [base, {**base, "source": "microsoft", "confidence": 0, "provenance": None}]
    for field, value in (
        ("source", []),
        ("confidence", True),
        ("expires_at", 9),
        ("sharing_restrictions", ["unknown", "unknown"]),
        ("provenance", 7),
    ):
        corpus.append({**base, field: value})
    extra = copy.deepcopy(base)
    extra["unexpected"] = True
    corpus.append(extra)
    for claim in corpus:
        document = {**claims(), "claims": [claim]}
        result = run(installed, "threat-intelligence-enrichment", "review", write_input(installed, document))
        assert (result.returncode == 0) == validator.is_valid(claim)


def test_installed_soc_default_lifecycle_and_older_followup(installed):
    skill = "soc-investigation-review"
    fixture = installed / skill / "assets/fixtures/redacted_entra_conflict.json"
    reports, transfers = installed / "reports", installed / "handoffs"
    question = "Did the scoped user sign in unexpectedly?"
    start = (
        "case-start",
        "--question",
        question,
        "--entra-export",
        fixture,
        "--case-id",
        "case-demo",
        "--case-dir",
        installed / "cases",
        "--out-dir",
        reports,
        "--handoff-dir",
        transfers,
    )
    result = successful(run(installed, skill, *start))
    assert "Unresolved" in result["answer"] and "unavailable" in result["answer"]
    assert "investigation-brief" in result["answer"] and question not in json.dumps(result)
    assert len(result["handoffs"]) == 6
    expected = (
        "ask-interpretation",
        "interpretation-collection",
        "collection-analysis",
        "analysis-review",
        "review-report",
        "shift-resume",
    )
    for item, name in zip(result["handoffs"], expected, strict=True):
        data, human = [Path(path).read_text() for path in item["paths"]]
        transfer = json.loads(data)
        assert transfer["template_id"] == name + "/v1"
        assert transfer["case_digest"] == result["case_digest"]
        assert all(ref in human for ref in transfer["allowed_evidence_refs"])
        assert all(value in human for value in ("account-a", "unavailable", "case-analyst"))
        assert "device-a" not in data + human and question not in data + human
    replay = successful(run(installed, skill, *start))
    assert all(item["status"] == "unchanged" for item in replay["handoffs"])
    baseline = Path(result["report_export"]["paths"][0])
    original = baseline.read_bytes()
    report = json.loads(original)["report"]
    case = result["case_path"]
    resume = ("--handoff", result["handoffs"][-1]["paths"][0], "--previous-report", baseline)
    assert successful(run(installed, skill, "case-resume", case, *resume))["answer"] == result["answer"]
    assert successful(run(installed, skill, "case-resume", case, *resume[:2]))["answer"] == result["answer"]
    follow = (
        "case-followup",
        case,
        "--question",
        "What changed?",
        "--previous-report",
        baseline,
        "--handoff-dir",
        transfers,
    )
    changed = json.loads(fixture.read_text())
    changed["exported_at"] = "2026-12-14T12:05:00Z"
    changed["coverage"][1]["status"] = "complete"
    changed["observations"].pop()
    evidence = write_input(installed, changed)
    update = successful(
        run(
            installed,
            skill,
            *follow,
            "--entra-export",
            evidence,
            "--out-dir",
            reports,
            "--template",
            "follow-up-retest",
        )
    )
    assert update["report_revision"] == 2 and update["brief"]["revision"] == 1
    assert update["report_id"] == result["report_id"]
    assert "Reused: " + changed["observations"][0]["ref"] in update["answer"]
    assert "Added: none" in update["answer"]
    missing = run(installed, skill, "case-resume", update["case_path"], "--handoff", update["handoffs"][-1]["paths"][0])
    assert missing.returncode == 2 and not missing.stdout
    assert "exact report" in json.loads(missing.stderr)["message"]
    assert "Baseline revision: 1" in update["answer"] and "evidence snapshot" in update["answer"]
    transfer = json.loads(Path(update["handoffs"][0]["paths"][0]).read_text())
    assert transfer["template_id"] == "followup-analysis/v1" and transfer["case_revision"] == 0
    assert transfer["details"]["report"]["revision"] == 1
    assert update["handoffs"][1]["status"] == "written"
    wrong = run(installed, skill, "case-resume", update["case_path"], *resume)
    assert wrong.returncode == 2 and not wrong.stdout
    assert "supplied case" in json.loads(wrong.stderr)["message"]
    older = successful(run(installed, skill, *follow, "--template", "technical-assessment"))
    assert older["report_revision"] == 1 and older["case_digest"] == result["case_digest"]
    assert report["evidence_snapshot"]["digest"] in older["answer"] and "technical-assessment" in older["answer"]
    review = json.loads(Path(result["handoffs"][3]["paths"][0]).read_text())
    assert review["details"]["alternatives"] == ["Expected account use", "Unexpected sign-in activity"]
    for alternative in review["details"]["alternatives"]:
        assert alternative in older["answer"]
    assert "Could this be expected account activity?" in older["answer"]
    assert "Unresolved" in older["answer"]
    assert baseline.read_bytes() == original
    clarify = successful(run(installed, skill, *follow, "--scope-changed"))
    assert clarify["status"] == "interpretation"
    transfer = json.loads(Path(clarify["handoffs"][0]["paths"][0]).read_text())
    assert transfer["template_id"] == "followup-interpretation/v1"


@pytest.mark.parametrize("status", ["complete", "partial", "stale", "error", "unavailable", "narrow"])
def test_installed_soc_empty_coverage_survives_resume(installed, status):
    skill = "soc-investigation-review"
    source = json.loads((installed / skill / "assets/fixtures/redacted_entra_conflict.json").read_text())
    source["coverage"] = source["coverage"][:1]
    source["observations"] = []
    if status == "narrow":
        source["coverage"][0]["start"] = "2026-12-14T01:00:00Z"
    else:
        source["coverage"][0]["status"] = status
    started = successful(
        run(
            installed,
            skill,
            "case-start",
            "--question",
            "Was this sign-in unusual?",
            "--entra-export",
            write_input(installed, source),
            "--case-id",
            "case-empty",
            "--case-dir",
            installed / "cases",
            "--handoff-dir",
            installed / "transfers",
            "--out-dir",
            installed / "reports",
        )
    )
    resumed = successful(
        run(
            installed,
            skill,
            "case-resume",
            started["case_path"],
            "--handoff",
            started["handoffs"][-1]["paths"][0],
            "--previous-report",
            started["report_export"]["paths"][0],
        )
    )
    assert started["brief"] == resumed["brief"]
    assert ("partial" if status == "narrow" else status) in resumed["handoff"]
    if status == "complete":
        assert (
            "No matching sign-ins in the supplied entra-signins export from 2026-12-14T00:00:00Z" in resumed["answer"]
        )
    else:
        assert "Unresolved" in resumed["answer"] and "No matching sign-ins" not in resumed["answer"]
