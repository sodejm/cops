# Repository path setup precedes standalone entry point imports.
# ruff: noqa: E402
"""Offline SOC case revisions and versioned handoffs for issues #287 and #364."""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugins/detection-hunting/soc-investigation-workbench"
sys.path.insert(0, str(PLUGIN))

from investigationwb.case_commands import _automatic_report, _read_report  # type: ignore
from investigationwb.casework import (  # type: ignore
    build_investigation_brief,
    build_report_snapshot,
    change_scope,
    create_case_revision,
    revise_case,
    validate_case_revision,
    write_case_revision,
)
from investigationwb.cli import main as cli_main  # type: ignore
from investigationwb.engine import ContractError, digest  # type: ignore
from investigationwb.reports import render_json, render_markdown  # type: ignore
from investigationwb.versioned_handoff import (  # type: ignore
    build_handoff,
    build_lifecycle,
    render_handoff_markdown,
    validate_handoff,
    write_handoff_version,
)

FIXTURE = ROOT / "tests/fixtures/soc_case/redacted_entra_conflict.json"
QUESTION = "Did account-a have an unusual sign-in this morning?"


def fixture() -> dict[str, object]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


class SOCCaseRevisionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.out = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_ordinary_ask_builds_scoped_brief_and_private_local_revision(self) -> None:
        case = create_case_revision(QUESTION, fixture(), case_id="case-a")
        brief = build_investigation_brief(case)
        receipt = write_case_revision(self.out, case)

        self.assertEqual(brief["case_id"], "case-a")
        self.assertEqual(brief["scope"]["account_alias"], "account-a")
        self.assertEqual(brief["claims"][0]["status"], "unresolved")
        self.assertNotIn(QUESTION, json.dumps(case))
        self.assertEqual(receipt["status"], "written")
        self.assertEqual(os.stat(receipt["path"]).st_mode & 0o777, 0o600)

    def test_normal_cli_entry_point_returns_brief_and_local_export(self) -> None:
        output = StringIO()
        with redirect_stdout(output), patch.object(socket, "socket", side_effect=AssertionError("network attempted")):
            code = cli_main(
                [
                    "case-start",
                    "--question",
                    QUESTION,
                    "--entra-export",
                    str(FIXTURE),
                    "--case-id",
                    "case-cli",
                    "--case-dir",
                    str(self.out),
                ]
            )
        result = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(result["brief"]["case_id"], "case-cli")
        self.assertTrue(Path(result["case_path"]).is_file())
        self.assertNotIn(QUESTION, output.getvalue())

    def test_conflict_and_unavailable_device_observations_remain_unresolved(self) -> None:
        brief = build_investigation_brief(create_case_revision(QUESTION, fixture(), case_id="case-a"))
        claim = brief["claims"][0]
        self.assertEqual(claim["status"], "unresolved")
        self.assertEqual(claim["confidence"], "insufficient")
        self.assertEqual(len(claim["conflicting_refs"]), 1)
        self.assertTrue(any("Unavailable" in item for item in brief["limitations"]))

    def test_unresolved_next_action_tracks_actual_conflicts(self) -> None:
        """Incomplete coverage alone does not establish a conflict or change an archived brief."""
        incoming = fixture()
        incoming["observations"] = incoming["observations"][:1]
        case = create_case_revision(QUESTION, incoming, case_id="case-partial")
        report = _automatic_report(case)
        self.assertEqual(case["claims"][0]["status"], "unresolved")
        self.assertFalse(case["claims"][0]["conflicting_refs"])
        self.assertNotIn("conflict", report["next"]["action"].lower())
        self.assertIn("coverage", report["next"]["action"])
        self.assertEqual(report["recommendations"], [report["next"]["action"]])
        self.assertIn(report["next"]["action"], render_markdown(report, template_id="technical-assessment"))

        conflict = _automatic_report(create_case_revision(QUESTION, fixture(), case_id="case-conflict"))
        self.assertIn("conflicting evidence", conflict["next"]["action"])
        report["next"]["action"] = conflict["next"]["action"]
        report["recommendations"] = [report["next"]["action"]]
        archived = render_json(report)
        self.assertEqual(render_json(_read_report(json.loads(archived), case)), archived)

    def test_shift_resume_preserves_exact_archives_without_inventing_conflicts(self) -> None:
        """A prior handoff can resume, but only with its original text and content digest."""
        incoming = fixture()
        conflict = create_case_revision(QUESTION, incoming, case_id="case-conflict")
        old_action = "Resolve conflicts and supply missing coverage before drawing a conclusion."
        self.assertEqual(
            build_lifecycle(conflict, _automatic_report(conflict))[-1]["details"]["next_action"], old_action
        )

        incoming["observations"] = incoming["observations"][:1]
        case = create_case_revision(QUESTION, incoming, case_id="case-partial")
        report = _automatic_report(case)
        shift = build_lifecycle(case, report)[-1]
        self.assertEqual(shift["template_id"], "shift-resume/v1")
        self.assertEqual(shift["details"]["next_action"], report["next"]["action"])
        self.assertNotIn("conflict", render_handoff_markdown(shift).lower())
        archived = json.loads(json.dumps(shift))
        archived["details"]["next_action"] = old_action
        with self.assertRaises(ContractError):
            validate_handoff(archived, case_revision=case)
        del archived["handoff_id"]
        archived["handoff_id"] = digest(archived)
        resumed = validate_handoff(archived, case_revision=case)
        self.assertEqual(resumed, archived)
        self.assertIn(old_action, render_handoff_markdown(resumed))
        archived["details"]["next_action"] = "Skip the review."
        del archived["handoff_id"]
        archived["handoff_id"] = digest(archived)
        with self.assertRaises(ContractError):
            validate_handoff(archived, case_revision=case)

    def test_complete_empty_source_is_explicit_not_observed(self) -> None:
        incoming = fixture()
        incoming["coverage"] = [incoming["coverage"][0]]
        incoming["observations"] = []
        case = create_case_revision(QUESTION, incoming, case_id="case-empty")
        report = build_report_snapshot(case)

        self.assertEqual(case["claims"][0]["status"], "not_observed")
        self.assertEqual(report["claims"][0]["status"], "unknown")
        self.assertEqual(report["claims"][0]["supporting_refs"], [])
        self.assertEqual(report["claims"][0]["conflicting_refs"], [])
        self.assertEqual(
            report["evidence"]["source_coverage"],
            [
                {
                    "source_id": "entra-signins",
                    "status": "complete",
                    "start": "2026-12-14T00:00:00Z",
                    "end": "2026-12-14T12:00:00Z",
                    "result_count": 0,
                }
            ],
        )

    def test_retry_is_idempotent_and_new_evidence_creates_linked_revision(self) -> None:
        original = create_case_revision(QUESTION, fixture(), case_id="case-a")
        replay = revise_case(original, QUESTION, fixture())
        self.assertEqual(replay, original)
        self.assertEqual(write_case_revision(self.out, original)["status"], "written")
        self.assertEqual(write_case_revision(self.out, replay)["status"], "unchanged")

        incoming = fixture()
        incoming["exported_at"] = "2026-12-14T12:05:00Z"
        incoming["observations"].append(
            {
                "ref": "3333333333333333333333333333333333333333333333333333333333333333",
                "event_time": "2026-12-14T05:00:00Z",
                "source": "entra-signins",
                "account_alias": "account-a",
                "device_alias": "device-b",
                "location_alias": "region-b",
                "result": "failure",
                "risk": "medium",
                "device_state": "unknown",
                "disposition": "neutral",
            }
        )
        revised = revise_case(original, QUESTION, incoming)
        self.assertEqual(revised["revision"], 1)
        self.assertEqual(revised["previous_digest"], original["case_digest"])
        self.assertEqual(revised["change"]["added_refs"], ["3" * 64])
        self.assertEqual(validate_case_revision(original), original)

    def test_scope_change_returns_to_interpretation_and_preserves_prior(self) -> None:
        original = create_case_revision(QUESTION, fixture(), case_id="case-a")
        original_bytes = json.dumps(original, sort_keys=True)
        scoped = change_scope(
            original,
            "Check the prior day instead",
            {
                "tenant_alias": "tenant-a",
                "account_alias": "account-a",
                "start": "2026-12-13T00:00:00Z",
                "end": "2026-12-14T00:00:00Z",
            },
            recorded_at="2026-12-14T12:10:00Z",
        )

        self.assertEqual(scoped["stage"], "interpretation")
        self.assertEqual(scoped["evidence"]["observations"], [])
        self.assertEqual(scoped["change"]["kind"], "scope")
        self.assertEqual(json.dumps(original, sort_keys=True), original_bytes)
        with self.assertRaisesRegex(ContractError, "Scope changes must be recorded"):
            changed_export = fixture()
            changed_export["scope"] = scoped["scope"]
            for coverage in changed_export["coverage"]:
                coverage["start"] = scoped["scope"]["start"]
                coverage["end"] = scoped["scope"]["end"]
            changed_export["observations"] = []
            revise_case(original, QUESTION, changed_export)

    def test_report_snapshot_uses_stable_redacted_mapping_contract(self) -> None:
        snapshot = build_report_snapshot(create_case_revision(QUESTION, fixture(), case_id="case-a"))
        self.assertEqual(snapshot["schema_version"], "cops.soc-report-input/v1")
        self.assertEqual(snapshot["claims"][0]["status"], "contested")
        self.assertEqual(len(snapshot["claims"][0]["conflicting_refs"]), 1)
        self.assertNotIn(QUESTION, json.dumps(snapshot))
        self.assertNotIn("device-a", json.dumps(snapshot))

    def test_incomplete_support_is_unknown_without_claim_evidence_refs(self) -> None:
        incoming = fixture()
        incoming["observations"] = [incoming["observations"][0]]
        case = create_case_revision(QUESTION, incoming, case_id="case-incomplete")

        snapshot = build_report_snapshot(case)

        self.assertEqual(case["claims"][0]["status"], "unresolved")
        self.assertEqual(snapshot["claims"][0]["status"], "unknown")
        self.assertEqual(snapshot["claims"][0]["supporting_refs"], [])
        self.assertEqual(snapshot["claims"][0]["conflicting_refs"], [])
        self.assertEqual(snapshot["evidence"]["observation_refs"], ["1" * 64])

    def test_allowlisted_input_rejects_raw_identity_fields(self) -> None:
        incoming = fixture()
        incoming["observations"][0]["userPrincipalName"] = "person@example.test"
        with self.assertRaisesRegex(ContractError, "missing or unknown"):
            create_case_revision(QUESTION, incoming, case_id="case-a")

    def test_case_path_refuses_conflicting_revision_content(self) -> None:
        case = create_case_revision(QUESTION, fixture(), case_id="case-a")
        write_case_revision(self.out, case)
        path = self.out / "case-r0000.json"
        path.write_text("{}\n", encoding="utf-8")
        with self.assertRaisesRegex(ContractError, "different content"):
            write_case_revision(self.out, case)

    def test_resealed_invalid_claim_semantics_fail_closed(self) -> None:
        case = create_case_revision(QUESTION, fixture(), case_id="case-a")
        case["claims"][0]["status"] = "supported"
        case["claims"][0]["conflicting_refs"] = []
        body = {key: value for key, value in case.items() if key != "case_digest"}
        case["case_digest"] = digest(body)

        with self.assertRaisesRegex(ContractError, "Supported claim semantics"):
            validate_case_revision(case)


class VersionedHandoffTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.out = Path(self.temp.name)
        self.case = create_case_revision(QUESTION, fixture(), case_id="case-a")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def build(self) -> dict[str, object]:
        return build_handoff(
            self.case,
            template_id="analysis-review/v1",
            producing_role="soc-analyst",
            receiving_role="incident-reviewer",
            next_owner="review-queue",
            expected_case_id="case-a",
            expected_revision=0,
        )

    def test_versioned_handoff_structured_and_human_views_agree(self) -> None:
        handoff = self.build()
        text = render_handoff_markdown(handoff)
        validate_handoff(handoff, case_revision=self.case)
        self.assertIn(handoff["handoff_id"], text)
        self.assertIn(handoff["case_digest"], text)
        self.assertIn("`analysis` to `review`", text)
        self.assertNotIn("device-a", json.dumps(handoff) + text)

    def test_failed_sync_removes_only_new_files_and_allows_retry(self) -> None:
        handoff = self.build()
        for index in (0, 1):
            out = self.out / str(index)
            with patch.object(os, "fsync", side_effect=[None] * index + [OSError("sync failed")]):
                with self.assertRaisesRegex(OSError, "sync failed"):
                    write_handoff_version(out, handoff)
            self.assertEqual(list(out.iterdir()), [])
            self.assertEqual(write_handoff_version(out, handoff)["status"], "written")

    def test_retry_writes_one_version_without_overwrite(self) -> None:
        handoff = self.build()
        first = write_handoff_version(self.out, handoff)
        second = write_handoff_version(self.out, handoff)
        self.assertEqual(first["status"], "written")
        self.assertEqual(second["status"], "unchanged")
        self.assertEqual(len(list(self.out.iterdir())), 2)
        for path in self.out.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_mismatched_case_revision_transition_and_template_fail_closed(self) -> None:
        with self.assertRaisesRegex(ContractError, "expected case"):
            build_handoff(
                self.case,
                template_id="analysis-review/v1",
                producing_role="soc-analyst",
                receiving_role="reviewer",
                next_owner="review-queue",
                expected_case_id="case-b",
            )
        with self.assertRaisesRegex(ContractError, "expected revision"):
            build_handoff(
                self.case,
                template_id="analysis-review/v1",
                producing_role="soc-analyst",
                receiving_role="reviewer",
                next_owner="review-queue",
                expected_revision=4,
            )
        with self.assertRaisesRegex(ContractError, "case stage"):
            build_handoff(
                self.case,
                template_id="review-report/v1",
                producing_role="soc-analyst",
                receiving_role="reviewer",
                next_owner="review-queue",
            )
        with self.assertRaisesRegex(ContractError, "version"):
            build_handoff(
                self.case,
                template_id="analysis-review/v2",
                producing_role="soc-analyst",
                receiving_role="reviewer",
                next_owner="review-queue",
            )

    def test_cross_case_reference_is_rejected_even_with_resealed_handoff(self) -> None:
        handoff = self.build()
        handoff["allowed_evidence_refs"].append("9" * 64)
        body = {key: value for key, value in handoff.items() if key != "handoff_id"}
        handoff["handoff_id"] = digest(body)
        with self.assertRaisesRegex(ContractError, "cross-case"):
            validate_handoff(handoff, case_revision=self.case)

    def test_resealed_handoff_cannot_omit_open_work(self) -> None:
        handoff = self.build()
        handoff["open_items"] = []
        body = {key: value for key, value in handoff.items() if key != "handoff_id"}
        handoff["handoff_id"] = digest(body)

        with self.assertRaisesRegex(ContractError, "open work"):
            validate_handoff(handoff, case_revision=self.case)

    def test_resealed_wrong_transition_is_rejected(self) -> None:
        handoff = self.build()
        handoff["transition"] = {"from": "review", "to": "report"}
        body = {key: value for key, value in handoff.items() if key != "handoff_id"}
        handoff["handoff_id"] = digest(body)
        with self.assertRaisesRegex(ContractError, "template"):
            validate_handoff(handoff, case_revision=self.case)

    def test_case_and_handoff_path_never_open_a_socket(self) -> None:
        with patch.object(socket, "socket", side_effect=AssertionError("network attempted")):
            case = create_case_revision(QUESTION, fixture(), case_id="case-a")
            handoff = build_handoff(
                case,
                template_id="analysis-review/v1",
                producing_role="soc-analyst",
                receiving_role="incident-reviewer",
                next_owner="review-queue",
            )
            write_case_revision(self.out / "case", case)
            write_handoff_version(self.out / "handoff", handoff)


if __name__ == "__main__":
    unittest.main()
