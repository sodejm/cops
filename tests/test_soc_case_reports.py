"""Focused unit tests for deterministic versioned SOC reports."""

import json
import os
import sys
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugins/detection-hunting/soc-investigation-workbench"
sys.path.insert(0, str(PLUGIN))

from investigationwb.report_files import write_report_version  # noqa: E402
from investigationwb.reports import (  # noqa: E402
    TEMPLATE_VERSIONS,
    ReportError,
    build_report,
    render_json,
    render_markdown,
)

REF_A = "a" * 64
REF_B = "b" * 64


def snapshot() -> dict:
    return {
        "schema_version": "cops.soc-report-input/v1",
        "case_id": "case-287",
        "revision": 4,
        "case_digest": "c" * 64,
        "scope": {
            "tenant_alias": "tenant-a",
            "account_alias": "account-a",
            "start": "2026-12-13T00:00:00Z",
            "end": "2026-12-14T00:00:00Z",
        },
        "evidence": {
            "source_counts": {"entra": 1, "sentinel": 0},
            "source_coverage": [
                {
                    "source_id": "sentinel",
                    "status": "unavailable",
                    "start": "2026-12-13T00:00:00Z",
                    "end": "2026-12-14T00:00:00Z",
                    "result_count": 0,
                },
                {
                    "source_id": "entra",
                    "status": "complete",
                    "start": "2026-12-13T00:00:00Z",
                    "end": "2026-12-14T00:00:00Z",
                    "result_count": 1,
                },
            ],
            "observation_refs": [REF_B, REF_A],
        },
        "claims": [
            {
                "claim_id": "claim-a",
                "summary": "A sign-in was observed during the scoped interval.",
                "status": "assessment",
                "confidence": "moderate",
                "supporting_refs": [REF_A],
                "conflicting_refs": [],
            },
            {
                "claim_id": "claim-b",
                "summary": "Sentinel context remains unresolved.",
                "status": "unknown",
                "confidence": "unknown",
                "supporting_refs": [],
                "conflicting_refs": [],
            },
        ],
        "limitations": ["Sentinel was unavailable for the scoped interval."],
    }


def report_input(**overrides):
    values = {
        "question": "Was suspicious access observed?",
        "disposition": "Suspicious access was observed; broader impact remains unresolved.",
        "confidence": "moderate",
        "confidence_basis": "One complete source supports the finding; another source was unavailable.",
        "next_action": "Review the unavailable Sentinel interval.",
        "open_questions": ["Did related resource access occur?"],
        "recommendations": ["Restore Sentinel coverage and retest."],
        "next_owner": "analyst-b",
    }
    values.update(overrides)
    return values


@pytest.mark.parametrize("index", [0, 1])
def test_interrupted_report_export_allows_retry(tmp_path, monkeypatch, index):
    report = build_report(snapshot(), **report_input())
    calls = iter(range(2))

    def interrupt_sync(_descriptor):
        if next(calls) == index:
            raise OSError("sync failed")

    with monkeypatch.context() as context:
        context.setattr(os, "fsync", interrupt_sync)
        with pytest.raises(OSError, match="sync failed"):
            write_report_version(tmp_path, report)
    assert list(tmp_path.iterdir()) == []
    assert write_report_version(tmp_path, report)["status"] == "written"


def test_default_brief_and_json_are_deterministic_and_traceable():
    first = build_report(snapshot(), **report_input())
    second = build_report(deepcopy(snapshot()), **report_input())

    assert first == second
    assert render_markdown(first) == render_markdown(second)
    assert render_json(first) == render_json(second)
    assert first["template"] == {"id": "investigation-brief", "version": 1}
    assert first["evidence_snapshot"]["observation_refs"] == [REF_A, REF_B]
    assert first["claims"][0]["supporting_refs"] == [REF_A]
    assert "sentinel`: unavailable, 0 result(s)" in render_markdown(first)


def test_all_templates_preserve_findings_and_identify_version():
    report = build_report(snapshot(), **report_input())
    claims = deepcopy(report["claims"])

    for template_id, version in TEMPLATE_VERSIONS.items():
        markdown = render_markdown(report, template_id=template_id)
        exported = render_json(report, template_id=template_id)
        assert f"Template: `{template_id}` version {version}" in markdown
        assert f'"id":"{template_id}"' in exported
        assert report["claims"] == claims
        assert report["template"]["id"] == "investigation-brief"


def test_technical_view_preserves_open_questions_without_inventing_signin_hypotheses():
    report = build_report(snapshot(), **report_input())
    markdown = render_markdown(report, template_id="technical-assessment")
    assert "Did related resource access occur?" in markdown
    assert "Expected account use" not in markdown and "Unexpected sign-in activity" not in markdown


def test_technical_v1_replays_until_an_explicit_v2_request(tmp_path):
    original = snapshot()
    original["claims"][0]["claim_id"] = "claim-unusual-signin"
    legacy = build_report(original, **report_input(template_id="technical-assessment"))
    legacy["template"]["version"] = 1
    before = deepcopy(legacy)
    assert "### Hypotheses considered" not in render_markdown(legacy)
    assert "## Open questions" not in render_markdown(legacy)
    assert json.loads(render_json(legacy))["report"] == before
    assert write_report_version(tmp_path, legacy)["status"] == "written"

    selected = json.loads(render_json(legacy, template_id="technical-assessment"))
    current = selected["report"]
    assert current["template"] == selected["template"] == {"id": "technical-assessment", "version": 2}
    assert current == {**before, "template": current["template"]}
    assert "Expected account use" in render_markdown(current)
    assert "Did related resource access occur?" in render_markdown(current)
    with pytest.raises(ReportError, match="different content"):
        write_report_version(tmp_path, current)
    assert write_report_version(tmp_path / "v2", current)["status"] == "written"
    assert write_report_version(tmp_path, legacy)["status"] == "unchanged"
    assert legacy == before


@pytest.mark.parametrize("version", [True, 1.0, 0, 3, "1"])
def test_technical_view_rejects_invalid_versions(version):
    report = build_report(snapshot(), **report_input(template_id="technical-assessment"))
    report["template"]["version"] = version
    with pytest.raises(ReportError):
        render_markdown(report)


def test_identical_follow_up_reuses_record_and_new_evidence_revises_it():
    first = build_report(snapshot(), **report_input())
    same = build_report(snapshot(), previous_report=first, **report_input(template_id="technical-assessment"))
    assert same == first

    changed = snapshot()
    changed["revision"] = 5
    changed["case_digest"] = "d" * 64
    changed["evidence"]["source_counts"]["entra"] = 2
    changed["evidence"]["source_coverage"][1]["result_count"] = 2
    changed["evidence"]["observation_refs"].append("e" * 64)
    changed["claims"][0]["supporting_refs"].append("e" * 64)
    second = build_report(
        changed,
        previous_report=first,
        **report_input(disposition="Suspicious access and related activity were observed."),
    )

    assert second["report_id"] == first["report_id"]
    assert second["revision"] == 2
    assert second["changes"] == {
        "baseline_revision": 1,
        "summary": ["case revision", "case digest", "evidence snapshot", "disposition", "claims"],
    }
    follow_up = render_markdown(second, template_id="follow-up-retest")
    assert "Baseline revision: 1" in follow_up
    assert "- evidence snapshot" in follow_up
    assert "Added: " + "e" * 64 in follow_up
    assert f"Reused: {REF_A}, {REF_B}" in follow_up
    older = deepcopy(second)
    del older["evidence_usage"]
    assert "Baseline revision: 1" in render_markdown(older, template_id="follow-up-retest")
    second["evidence_usage"]["added"] = ["f" * 64]
    with pytest.raises(ReportError, match="evidence_usage"):
        render_json(second)


def test_sensitive_fields_and_credential_values_are_redacted():
    supplied = snapshot()
    supplied["claims"][0]["customer_email"] = "person@example.invalid"
    supplied["claims"][0]["summary"] += " api_key=super-secret"
    report = build_report(
        supplied,
        **report_input(
            confidence_basis="password=hunter2 was not retained",
            open_questions=["Was api_key=question-secret rotated?"],
        ),
    )
    exports = render_markdown(report) + render_json(report)

    assert "person@example.invalid" not in exports
    assert "super-secret" not in exports
    assert "hunter2" not in exports
    assert "question-secret" not in exports
    assert report["redaction"]["state"] == "applied"
    assert report["redaction"]["paths"] == [
        "open_questions[0]",
        "report.confidence_basis",
        "snapshot.claims[0].customer_email",
        "snapshot.claims[0].summary",
    ]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda value: value.pop("case_digest"),
        lambda value: value["claims"][0].update({"supporting_refs": []}),
        lambda value: value["claims"][1].update({"supporting_refs": [REF_B]}),
        lambda value: value["claims"][0].update({"conflicting_refs": [REF_B]}),
        lambda value: value["evidence"]["source_coverage"][0].update({"status": "complete", "result_count": 1}),
        lambda value: value.update({"raw": "provider record"}),
    ],
)
def test_invalid_or_missing_report_input_fails_closed(mutate):
    supplied = snapshot()
    mutate(supplied)
    with pytest.raises(ReportError):
        build_report(supplied, **report_input())


def test_rendering_opens_no_socket(monkeypatch):
    import socket

    monkeypatch.setattr(socket, "socket", lambda *args, **kwargs: pytest.fail("socket opened"))
    report = build_report(snapshot(), **report_input())
    render_markdown(report)
    render_json(report)
