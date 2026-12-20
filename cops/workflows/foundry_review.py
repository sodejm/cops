"""Read aggregate counts from a supplied Foundry review without invoking an agent."""

import json
import re

from cops.pack_assets.inventory.foundry_gates import summarize
from cops.pack_assets.inventory.reader_cli import read_document

REQUEST = re.compile(
    r"(?:please )?(?:review|summarize|check|reconcile) (?:(?:my|the|this|a|our) )?"
    r"(?:saved |local )?foundry (?:agent )?(?:review )?report(?: offline)?[.?!]?",
    re.I,
)
GENERIC = re.compile(r"(?:please )?(?:review|summarize|check) (?:my|the|this) (?:saved )?report[.?!]?", re.I)
REPLY = "Foundry Agent Review"


def handles_foundry(args):
    return args.foundry_report is not None or bool(re.search(r"\bfoundry\b", args.query or "", re.I))


def review_foundry(args):
    """Resolve intent before inspecting the local file, including on a reply."""

    def emit(status, message, **counts):
        if args.json:
            print(json.dumps({"status": status, "message": message, **counts}, sort_keys=True))
        else:
            print(message)
            for name, value in counts.items():
                print(f"{name}: {json.dumps(value, sort_keys=True)}")
        return 0 if status in ("reviewed", "cancelled") else 1

    query = " ".join((args.query or "").split())
    reply = (args.reply or "").strip().casefold()
    if reply == "cancel":
        return emit("cancelled", "Cancelled before reading a report.")
    if any(value is not None for value in (args.resume, args.run_dir, args.output, args.case_id, args.entra_export)):
        return emit("invalid_request", "Use a separate request for each workflow.")
    if GENERIC.fullmatch(query):
        if reply != REPLY.casefold():
            return emit(
                "clarification_required",
                f'Review saved Foundry counts? Repeat with --reply "{REPLY}" or --reply cancel.',
            )
    elif not REQUEST.fullmatch(query) or args.reply is not None:
        return emit("invalid_request", 'For a single offline review, ask "Review this saved Foundry report".')
    if args.foundry_report is None:
        return emit("input_required", "Supply --foundry-report PATH to a saved Foundry review report.")
    try:
        document = read_document(args.foundry_report)
        counts = summarize(document)
    except OSError, ValueError, TypeError, RecursionError, OverflowError:
        return emit("invalid_report", "Supply a consistent foundry.review-report/v1 JSON file of at most 1 MiB.")
    scope = "synthetic" if document.get("environment") == "synthetic" else "supplied, provenance unverified"
    return emit(
        "reviewed",
        "Offline counts only. No agent was run or authorization independently verified.",
        evidence_scope=scope,
        **counts,
    )
