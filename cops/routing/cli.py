"""Command-line interface for COPS specialist agent discovery and advisory routing."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from .catalog import UnknownSpecialistError, get_specialist, load_specialists_registry
from .classifier import _clarification, route_request, select_specialist
from .detection_quality import QUESTION, SCOPE_OPTIONS, needs_suite_choice, route_bundled_review
from .input_kinds import INPUT_KINDS, input_guidance
from .model_advisor import COMPLEXITIES, EFFORTS, TASK_KINDS, ModelCatalogError, advise_models, load_catalog
from .models import RoutingDecision


def add_journey_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--input-kind",
        choices=INPUT_KINDS,
        action="append",
        help="describe the evidence available for review (repeatable)",
    )
    parser.add_argument("--select", metavar="SPECIALIST_ID", help="apply your specialist choice to the original query")
    parser.add_argument("--details", action="store_true", help="show routing rationale and advisory details")


def render_decision(decision: RoutingDecision, *, details: bool = False) -> None:
    next_steps = decision.next_steps or {}
    print(f"Interpretation — {next_steps['interpretation']}")
    if decision.clarification:
        print(decision.clarification["question"])
        for label in decision.clarification.get("scope_options", ()):
            print(f"  {label}")
        for option in decision.clarification["options"]:
            print(f"  {option['label']} — {option['one_line_purpose']}")
            print(f"    Reply — {option['approval_in_words']}")
            if details:
                print(f"    Specialist ID — {option['specialist_id']}")
                if option.get("suggested_input"):
                    print(f"    Suggested input — {option['suggested_input']}")
                for tool in option["tools"]:
                    print(f"    Command — {tool}")
    elif decision.primary_profile:
        profile = decision.primary_profile
        print(f"{profile.display_name} — {profile.one_line_purpose}")
        if details:
            print(f"  Specialist ID — {profile.id}")
            for tool in profile.tools:
                print(f"  Command — {tool}")
            for label, tier in (("Discuss", "to_discuss"), ("Analyze", "to_analyze"), ("Execute", "to_execute")):
                items = next_steps["you_provide"].get(tier, [])
                if items:
                    print(f"  {label} — {', '.join(items)}")
            if decision.interactive_authorization_required:
                print("  Execution would require separate interactive authorization.")
    print(f"First step — {next_steps['first_step']}")
    if decision.triad_plan:
        plan = decision.triad_plan
        for role, member in (("Primary", plan.primary), ("Skeptic", plan.skeptic), ("Auditor", plan.auditor)):
            print(f"  {role} — {member.display_name} — {member.one_line_purpose}")
        if details:
            for step in plan.handoff_steps:
                print(f"  {step}")
    if details:
        if decision.ranked_candidates:
            print(f"Routing confidence — {decision.confidence * 100:.1f}%")
        for reason in decision.match_reasons:
            print(f"  {reason}")


def route_for_cli(args: argparse.Namespace, registry_path: Path | None = None) -> RoutingDecision:
    critical = getattr(args, "critical", False)
    if args.select is not None:
        return select_specialist(args.query, args.select, registry_path=registry_path, force_critical=critical)
    kinds = tuple(args.input_kind or ())
    if not kinds and needs_suite_choice(args.query):
        decision = _clarification(
            args.query,
            [],
            "The request does not specify which detections to review.",
            {},
            question=QUESTION,
        )
        return replace(
            decision,
            clarification={**decision.clarification, "scope_options": list(SCOPE_OPTIONS)},
            next_steps={**decision.next_steps, "first_step": "Reply with your choice to the review request."},
        )
    bundled = route_bundled_review(args.query, registry_path=registry_path, force_critical=critical)
    if bundled and (not kinds or set(kinds) == {"detection-rule"}):
        return bundled
    general = route_request(args.query, registry_path=registry_path, force_critical=critical, input_kinds=kinds)
    if bundled:
        candidates = list(bundled.ranked_candidates)
        candidates.extend(c for c in general.ranked_candidates if c.profile.id != bundled.primary_profile.id)
        return _clarification(
            args.query,
            candidates,
            "The stated goal and declared evidence do not identify the same single specialist.",
            input_guidance(kinds),
            question="Which outcome should the review prioritize?",
        )
    return general


def emit_selection_error(args: argparse.Namespace, error: UnknownSpecialistError) -> int:
    print(json.dumps({"error": error.code}) if args.json else f"{error.code}: {error}", file=sys.stderr)
    return 2


def add_model_arguments(parser: argparse.ArgumentParser) -> None:
    """Keep model advice options identical across the two public route CLIs."""
    parser.add_argument("--suggest-model", action="store_true", help="include advisory model and effort requirements")
    parser.add_argument("--model-catalog", type=Path, help="fresh host model catalog JSON (implies --suggest-model)")
    parser.add_argument(
        "--task-kind", choices=TASK_KINDS, default="auto", help="override model advice task classification"
    )
    parser.add_argument("--complexity", choices=COMPLEXITIES, default="auto", help="override model advice complexity")
    parser.add_argument("--current-model", help="exact currently selected host model ID")
    parser.add_argument("--current-effort", choices=EFFORTS, help="currently selected reasoning effort")


def _model_advice(args: argparse.Namespace) -> dict | None:
    catalog_path = getattr(args, "model_catalog", None)
    task_kind = getattr(args, "task_kind", "auto")
    complexity = getattr(args, "complexity", "auto")
    current_model = getattr(args, "current_model", None)
    current_effort = getattr(args, "current_effort", None)
    if not (
        getattr(args, "suggest_model", False)
        or catalog_path
        or task_kind != "auto"
        or complexity != "auto"
        or current_model
        or current_effort
    ):
        return None
    return advise_models(
        args.query,
        catalog=load_catalog(catalog_path) if catalog_path else None,
        task_kind=task_kind,
        complexity=complexity,
        current_model=current_model,
        current_effort=current_effort,
    )


def command_list(args: argparse.Namespace) -> int:
    profiles = load_specialists_registry()
    if args.json:
        print(json.dumps([p.to_dict() for p in profiles], indent=2))
        return 0

    header = ("PROFILE ID", "DOMAIN", "CRITICALITY", "AUTH REQ", "PRIMARY PLUGIN")
    rows = [
        (
            p.id,
            p.domain,
            p.criticality,
            "YES" if p.interactive_authorization_required else "no",
            p.primary_plugin,
        )
        for p in profiles
    ]
    widths = [max(len(row[i]) for row in [header, *rows]) for i in range(len(header))]
    print("  ".join(h.ljust(widths[i]) for i, h in enumerate(header)))
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print("  ".join(val.ljust(widths[i]) for i, val in enumerate(row)))
    return 0


def command_info(args: argparse.Namespace) -> int:
    profile = get_specialist(args.specialist_id)
    if args.json:
        print(json.dumps(profile.to_dict(), indent=2))
        return 0

    print(f"\nProfile ID        : {profile.id}")
    print(f"Display Name      : {profile.display_name}")
    print(f"Domain            : {profile.domain}")
    print(f"Criticality       : {profile.criticality}")
    print(f"Auth Required     : {profile.interactive_authorization_required}")
    print(f"Primary Plugin    : {profile.primary_plugin}")
    print(f"Contract File     : {profile.contract_file}")
    print(f"Skills            : {', '.join(profile.skills)}")
    print(f"Tools             : {', '.join(profile.tools)}")
    if profile.triad_defaults:
        print("Triad Defaults    :")
        print(f"  - Skeptic Profile : {profile.triad_defaults['skeptic_profile_id']}")
        print(f"  - Auditor Profile : {profile.triad_defaults['auditor_profile_id']}")
    print(f"\nDescription:\n  {profile.description}\n")
    return 0


def command_route(args: argparse.Namespace) -> int:
    if getattr(args, "authorize", False):
        print("error: execution authorization has been retired; routing is advisory only", file=sys.stderr)
        return 2
    # Validate untrusted catalog input before advisory routing.
    try:
        advice = _model_advice(args)
    except ModelCatalogError as exc:
        print(f"Model advice error: {exc}", file=sys.stderr)
        return 2
    try:
        decision = route_for_cli(args)
    except UnknownSpecialistError as exc:
        return emit_selection_error(args, exc)
    out = decision.to_dict()
    if advice is not None:
        out["model_advice"] = advice

    if args.json:
        print(json.dumps(out, indent=2))
        return 0

    render_decision(decision, details=args.details)
    if advice is not None:
        print(f"\n  Model Advice (advisory only): {advice['status']}")
        print(f"    {advice['task']['reason']}")
        recommendation = advice["recommendation"]
        if recommendation:
            print(f"    Suggested: {recommendation['model_id']} / {recommendation['effort']}")
        print(f"    Current settings: {advice['current']['status']}")
        for model_id, reasons in advice["excluded"].items():
            print(f"    Excluded {model_id}: {', '.join(reasons)}")
        print(f"    Next: {advice['next_action']}")

    return 0


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and (
        argv[0] == "authorize" or (argv[0] == "route" and any(a.split("=", 1)[0] == "--authorize" for a in argv[1:]))
    ):
        print("error: execution authorization has been retired; routing is advisory only", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(
        prog="python3 -m cops.routing",
        description="COPS advisory specialist routing CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # list
    list_p = subparsers.add_parser("list", help="List all available specialist agent profiles")
    list_p.add_argument("--json", action="store_true", help="Output JSON format")
    list_p.set_defaults(func=command_list)

    # info
    info_p = subparsers.add_parser("info", help="Get detailed profile information")
    info_p.add_argument("specialist_id", help="Specialist profile ID (e.g. cops-sentinel-kql-engineer)")
    info_p.add_argument("--json", action="store_true", help="Output JSON format")
    info_p.set_defaults(func=command_info)

    # route
    route_p = subparsers.add_parser("route", help="Route a request to the optimal specialist profile")
    route_p.add_argument("query", help="Security task description or natural language query")
    route_p.add_argument("--critical", action="store_true", help="Force critical criticality level (triad)")
    route_p.add_argument("--json", action="store_true", help="Output JSON format")
    add_journey_arguments(route_p)
    add_model_arguments(route_p)
    route_p.set_defaults(func=command_route)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
