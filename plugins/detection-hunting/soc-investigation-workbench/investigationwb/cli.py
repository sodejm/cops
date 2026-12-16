"""Small local CLI. Reports and errors never print input prose."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .casework import (build_investigation_brief, build_report_snapshot, create_case_revision,
                       validate_case_revision, write_case_revision)
from .engine import ContractError, digest, import_result, next_steps, report, revise, validate
from .files import read_regular
from .handoff import write_handoff
from .intake import ingest_sources
from .report_files import write_report_version
from .reports import ReportError, build_report
from .vendor import handoff, sync, verify
from .versioned_handoff import build_handoff, write_handoff_version


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ContractError("JSON object contains duplicate keys.")
        value[key] = item
    return value


def read_json(path: Path) -> Any:
    return json.loads(read_regular(path).decode("utf-8"), object_pairs_hook=_pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ContractError("Non-finite JSON number.")))


def write_snapshot(path: Path, case: dict[str, Any]) -> None:
    """Validate before exclusive creation; use owner-only mode on POSIX."""
    validate(case)
    encoded = (json.dumps(case, indent=2, allow_nan=False) + "\n").encode()
    if len(encoded) > 8 * 1024 * 1024:
        raise ContractError("Output exceeds the 8 MiB case limit.")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Plan analyst-led investigations; execute no queries.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("validate", "next", "report", "import", "revise", "handoff"):
        command = commands.add_parser(name)
        command.add_argument("case", type=Path)
        if name in ("import", "revise"):
            command.add_argument("input", type=Path)
            command.add_argument("--out", type=Path, required=True)
        if name == "handoff":
            command.add_argument("--step", required=True)

    # intake command
    intake_cmd = commands.add_parser("intake", help="Ingest multi-source exports into a validated case.")
    intake_cmd.add_argument("--case-id", required=True, help="Unique case identifier alias.")
    intake_cmd.add_argument("--tenant", required=True, help="Tenant identifier alias.")
    intake_cmd.add_argument("--workspace", required=True, help="Workspace identifier alias.")
    intake_cmd.add_argument("--start", required=True, help="Case window start UTC timestamp.")
    intake_cmd.add_argument("--end", required=True, help="Case window end UTC timestamp.")
    intake_cmd.add_argument("--sources", nargs="+", required=True, help="Export files [format:path or path].")
    intake_cmd.add_argument("--out", type=Path, required=True, help="Output destination for initial case snapshot.")

    # export-handoff command
    handoff_cmd = commands.add_parser("export-handoff", help="Export Markdown and JSON handoff artifacts.")
    handoff_cmd.add_argument("case", type=Path, help="Case snapshot JSON.")
    handoff_cmd.add_argument("--out-dir", type=Path, required=True, help="Destination directory for handoff artifacts.")

    case_start = commands.add_parser(
        "case-start", help="Create an immutable local case revision from a redacted Entra export."
    )
    case_start.add_argument("--question", required=True, help="One ordinary investigation question.")
    case_start.add_argument("--entra-export", type=Path, required=True,
                            help="Allowlisted, already-redacted Entra JSON export.")
    case_start.add_argument("--case-id", required=True, help="Opaque lowercase case alias.")
    case_start.add_argument("--case-dir", type=Path, required=True,
                            help="Private directory for immutable case revisions.")

    case_handoff = commands.add_parser(
        "case-handoff", help="Export a validated versioned handoff for one case revision."
    )
    case_handoff.add_argument("case", type=Path, help="Immutable case revision JSON.")
    case_handoff.add_argument("--template", required=True, help="Versioned template, for example analysis-review/v1.")
    case_handoff.add_argument("--producing-role", required=True)
    case_handoff.add_argument("--receiving-role", required=True)
    case_handoff.add_argument("--next-owner", required=True)
    case_handoff.add_argument("--out-dir", type=Path, required=True)

    case_report = commands.add_parser(
        "case-report", help="Export a versioned report from one local case revision."
    )
    case_report.add_argument("case", type=Path, help="Immutable case revision JSON.")
    case_report.add_argument("--question", required=True)
    case_report.add_argument("--disposition", required=True)
    case_report.add_argument("--confidence", choices=("low", "moderate", "high", "unknown"), required=True)
    case_report.add_argument("--confidence-basis", required=True)
    case_report.add_argument("--next-action", required=True)
    case_report.add_argument("--next-owner")
    case_report.add_argument("--open-question", action="append", default=[])
    case_report.add_argument("--recommendation", action="append", default=[])
    case_report.add_argument("--template", default="investigation-brief")
    case_report.add_argument("--previous-report", type=Path)
    case_report.add_argument("--out-dir", type=Path, required=True)

    command = commands.add_parser("verify-vendor")
    command.add_argument("--source", type=Path)
    command = commands.add_parser("vendor-sync")
    command.add_argument("source", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "verify-vendor":
            output = verify(source=args.source)
        elif args.command == "vendor-sync":
            output = sync(args.source)
        elif args.command == "intake":
            case = ingest_sources(
                source_specs=args.sources,
                case_id=args.case_id,
                tenant=args.tenant,
                workspace=args.workspace,
                start=args.start,
                end=args.end,
            )
            write_snapshot(args.out, case)
            output = {"status": "intake_complete", "case_id": case["id"], "snapshot_hash": digest(case)}
        elif args.command == "export-handoff":
            case = validate(read_json(args.case))
            output = write_handoff(args.out_dir, case)
        elif args.command == "case-start":
            case = create_case_revision(
                args.question, read_json(args.entra_export), case_id=args.case_id
            )
            receipt = write_case_revision(args.case_dir, case)
            output = {"status": receipt["status"], "brief": build_investigation_brief(case),
                      "case_path": receipt["path"]}
        elif args.command == "case-handoff":
            case = validate_case_revision(read_json(args.case))
            exported = build_handoff(
                case, template_id=args.template, producing_role=args.producing_role,
                receiving_role=args.receiving_role, next_owner=args.next_owner,
                expected_case_id=case["case_id"], expected_revision=case["revision"],
            )
            output = write_handoff_version(args.out_dir, exported)
        elif args.command == "case-report":
            case = validate_case_revision(read_json(args.case))
            previous = None
            if args.previous_report:
                previous_export = read_json(args.previous_report)
                if (not isinstance(previous_export, dict) or
                        previous_export.get("schema_version") != "cops.soc-case-report-export/v1" or
                        previous_export.get("format") != "json" or
                        not isinstance(previous_export.get("report"), dict)):
                    raise ReportError("previous_report: expected a case report JSON export")
                previous = previous_export["report"]
            exported = build_report(
                build_report_snapshot(case), question=args.question,
                disposition=args.disposition, confidence=args.confidence,
                confidence_basis=args.confidence_basis, next_action=args.next_action,
                next_owner=args.next_owner, open_questions=args.open_question,
                recommendations=args.recommendation, template_id=args.template,
                previous_report=previous,
            )
            output = write_report_version(args.out_dir, exported)
        else:
            case = validate(read_json(args.case))
            if args.command == "validate":
                output = {"status": "valid", "snapshot_hash": digest(case)}
            elif args.command == "next":
                output = next_steps(case)
            elif args.command == "report":
                output = report(case)
            elif args.command == "handoff":
                output = handoff(case, args.step)
            else:
                incoming = read_json(args.input)
                revised = import_result(case, incoming) if args.command == "import" else revise(case, incoming)
                write_snapshot(args.out, revised)
                output = {"status": "written", "snapshot_hash": digest(revised)}
        print(json.dumps(output, indent=2, allow_nan=False))
        return 0
    except (ContractError, ReportError) as exc:
        print(json.dumps({"error": "contract", "message": str(exc)}), file=sys.stderr)
        return 2
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, RecursionError):
        print(json.dumps({"error": "input_or_io", "message": "Input is malformed, unavailable, or output already exists."}),
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
