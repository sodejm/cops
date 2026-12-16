"""Local case workflow shared by the workbench and installed review runner."""

from __future__ import annotations

import json
from pathlib import Path

from .casework import (
    build_investigation_brief,
    build_report_snapshot,
    create_case_revision,
    revise_case,
    validate_case_revision,
    write_case_revision,
)
from .engine import require
from .report_files import write_report_version
from .reports import build_report, present_report, render_json, render_markdown, validate_report
from .versioned_handoff import (
    build_handoff,
    build_lifecycle,
    render_handoff_markdown,
    validate_handoff,
    write_handoff_version,
)

CASE_COMMANDS = {"case-start", "case-report", "case-handoff", "case-followup", "case-resume"}


def add_case_commands(commands):
    """Register only bounded actions against local case files."""
    start = commands.add_parser("case-start")
    start.add_argument("--question", required=True)
    start.add_argument("--entra-export", type=Path, required=True)
    start.add_argument("--case-id", required=True)
    start.add_argument("--case-dir", type=Path, required=True)
    handoff = commands.add_parser("case-handoff")
    handoff.add_argument("case", type=Path)
    handoff.add_argument("--template", required=True)
    handoff.add_argument("--producing-role", required=True)
    handoff.add_argument("--receiving-role", required=True)
    handoff.add_argument("--next-owner", required=True)
    handoff.add_argument("--out-dir", type=Path, required=True)
    report = commands.add_parser("case-report")
    report.add_argument("case", type=Path)
    report.add_argument("--question", required=True)
    report.add_argument("--disposition", required=True)
    report.add_argument("--confidence", choices=("low", "moderate", "high", "unknown"), required=True)
    report.add_argument("--confidence-basis", required=True)
    report.add_argument("--next-action", required=True)
    report.add_argument("--next-owner")
    report.add_argument("--open-question", action="append", default=[])
    report.add_argument("--recommendation", action="append", default=[])
    report.add_argument("--template", default="investigation-brief")
    report.add_argument("--previous-report", type=Path)
    report.add_argument("--out-dir", type=Path, required=True)

    follow = commands.add_parser("case-followup", help="Reuse a report or supply new same-scope evidence.")
    follow.add_argument("case", type=Path)
    follow.add_argument("--previous-report", type=Path, required=True)
    follow.add_argument("--question", required=True)
    follow.add_argument("--entra-export", type=Path)
    follow.add_argument("--case-dir", type=Path)
    follow.add_argument("--scope-changed", action="store_true")
    start.add_argument("--template", help="Optional presentation. The default is an investigation brief.")
    follow.add_argument(
        "--template",
        help="Reuse the saved view for unchanged evidence. New evidence defaults to an investigation brief.",
    )
    for command in (start, follow):
        command.add_argument("--out-dir", type=Path, help="Export this report locally as Markdown and JSON.")
        command.add_argument("--handoff-dir", type=Path, help="Save lifecycle handoffs locally.")
    resume = commands.add_parser("case-resume", help="Open a shift handoff against its exact case revision.")
    resume.add_argument("case", type=Path)
    resume.add_argument("--handoff", required=True, type=Path)
    resume.add_argument("--previous-report", type=Path)


def _automatic_report(case, previous=None):
    """Derive the next action from this revision, keeping missing coverage distinct from conflicts."""
    claim = case["claims"][0]
    if claim["status"] == "supported":
        disposition = "The supplied observations support unusual sign-in activity."
        basis = "Supporting observations with complete supplied coverage and no conflicting observations."
        action = "Confirm whether the account owner expected this activity."
    elif claim["status"] == "not_observed":
        scope = case["scope"]
        disposition = (
            f"No matching sign-ins in the supplied entra-signins export from {scope['start']} to {scope['end']}."
        )
        basis = "Full supplied sign-in coverage for this window only."
        action = "Confirm that the scoped account and window match the question."
    else:
        disposition = "Unresolved. The supplied evidence cannot establish unusual sign-in activity."
        basis = " ".join(case["limitations"]) or "No conclusive observations."
        action = (
            "Review conflicting evidence and supply any missing coverage."
            if claim["conflicting_refs"]
            else "Review the supplied observations and confirm coverage for the scoped account and time window."
        )
    return build_report(
        build_report_snapshot(case),
        previous_report=previous,
        question=previous["question"] if previous else "Was sign-in activity unusual for the scoped account?",
        disposition=disposition,
        confidence="unknown" if claim["status"] == "unresolved" else "moderate",
        confidence_basis=basis,
        next_action=action,
        next_owner="case-analyst",
        open_questions=["Could this be expected account activity?"] if claim["status"] == "unresolved" else [],
        recommendations=[action],
    )


def _read_report(envelope, case):
    require(type(envelope) is dict and type(envelope.get("report")) is dict, "Expected a JSON report export.")
    report = validate_report(envelope["report"])
    require(json.loads(render_json(report)) == envelope, "Invalid report export envelope.")
    expected = _automatic_report(case)
    require(
        all(report[key] == expected[key] for key in ("case", "scope", "evidence_snapshot", "claims", "limitations")),
        "Report does not describe the supplied case and evidence.",
    )
    return report


def _present(args, case, report, stages):
    presentation = present_report(report, args.template)
    result = {
        "brief": build_investigation_brief(case),
        "case_digest": case["case_digest"],
        "report_id": report["report_id"],
        "report_revision": report["revision"],
        "answer": render_markdown(presentation),
    }
    if args.command == "case-start" or args.entra_export:
        directory = args.case_dir or args.case.parent
        saved = write_case_revision(directory, case)
        result.update(status=saved["status"], case_path=saved["path"])
    else:
        result.update(status="unchanged", case_path=str(args.case))
    if args.out_dir:
        result["report_export"] = write_report_version(args.out_dir, presentation)
    if args.handoff_dir:
        result["handoffs"] = [write_handoff_version(args.handoff_dir, item) for item in stages]
    return result


def run_case_command(args, read_json):
    """Validate all bindings before persisting a revision or rendering a response."""
    if args.command == "case-start":
        case = create_case_revision(args.question, read_json(args.entra_export), case_id=args.case_id)
        report = _automatic_report(case)
        return _present(args, case, report, build_lifecycle(case, report))

    case = validate_case_revision(read_json(args.case))
    if args.command == "case-handoff":
        record = build_handoff(
            case,
            template_id=args.template,
            producing_role=args.producing_role,
            receiving_role=args.receiving_role,
            next_owner=args.next_owner,
        )
        return write_handoff_version(args.out_dir, record)
    previous = _read_report(read_json(args.previous_report), case) if args.previous_report else None
    if args.command == "case-resume":
        transfer = validate_handoff(read_json(args.handoff), case_revision=case)
        require(transfer["template_id"] == "shift-resume/v1", "Resume requires a shift handoff.")
        reference = transfer["details"]["report"]
        if reference:
            # A default brief can be reproduced when the operator saved only
            # the transfer. Later revisions require their exact JSON export.
            previous = previous or _automatic_report(case)
            require(
                reference == {"id": previous["report_id"], "revision": previous["revision"]},
                "Supply the exact report referenced by this shift handoff.",
            )
        return {
            "brief": build_investigation_brief(case),
            "handoff": render_handoff_markdown(transfer),
            "answer": render_markdown(previous or _automatic_report(case)),
        }
    if args.command == "case-followup":
        stages = build_lifecycle(case, previous, followup_question=args.question, scope_changed=args.scope_changed)
        if args.scope_changed:
            require(
                not args.entra_export and not args.out_dir,
                "Confirm the new scope before collecting evidence or exporting another report.",
            )
            result = {"status": "interpretation", "answer": "Confirm scope and supply a new redacted export."}
            if args.handoff_dir:
                result["handoffs"] = [write_handoff_version(args.handoff_dir, stages[0])]
            return result
        report = previous
        if args.entra_export:
            revised = revise_case(case, args.question, read_json(args.entra_export))
            if revised != case:
                case = revised
                report = _automatic_report(case, previous)
                stages.extend(build_lifecycle(case, report))
        return _present(args, case, report, stages)
    report = build_report(
        build_report_snapshot(case),
        question=args.question,
        disposition=args.disposition,
        confidence=args.confidence,
        confidence_basis=args.confidence_basis,
        next_action=args.next_action,
        next_owner=args.next_owner,
        open_questions=args.open_question,
        recommendations=args.recommendation,
        template_id=args.template,
        previous_report=previous,
    )
    # An unchanged assessment reuses the previous record, including its original template.
    return write_report_version(args.out_dir, present_report(report, args.template))
