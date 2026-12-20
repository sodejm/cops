"""First-response adapter for the local SOC case-start operation."""

import json
import os
import sys
from argparse import Namespace
from contextlib import suppress
from functools import cache
from importlib import import_module
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from cops.catalog import ROOT
from cops.pack_assets.soc.review import read_json

_PACKAGE = f"{__package__}._soc_investigation"


class _ScopeMismatch(ValueError):
    """The validated export exceeds or falls short of a one-event request."""


@cache
def _case_runner():
    """Resolve the installed case entry point before passing it any file reader."""
    # Load the reviewed package from the checkout or wheel. Do not add the
    # caller's working directory or evidence directory to the import path.
    package = ROOT / "plugins/detection-hunting/soc-investigation-workbench/investigationwb"
    name = _PACKAGE
    spec = spec_from_file_location(name, package / "__init__.py", submodule_search_locations=[str(package)])
    if spec is None or spec.loader is None:
        raise ImportError("SOC workbench package is unavailable.")
    module = module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return import_module(f"{name}.case_commands").run_case_command


def _read_export(path: Path):
    """Keep input failures distinct from write failures without echoing evidence."""
    try:
        return read_json(path)
    except OSError as error:
        raise ValueError("Unreadable export") from error


def _read_single_export(path: Path):
    """Check the exact snapshot passed to case-start, without filtering or rereading."""
    workbench = import_module(f"{_PACKAGE}.casework")
    snapshot = _read_export(path)
    rows = workbench.validate_redacted_export(snapshot)["observations"]
    if len(rows) != 1 or rows[0]["source"] != "entra-signins":
        raise _ScopeMismatch
    return snapshot


def _stage_case(args: Namespace, staging: Path, output: Path) -> dict:
    """Build the whole revision privately and return only its final paths."""
    case_id = f"case-{uuid4().hex}" if args.case_id is None else args.case_id
    start_args = Namespace(
        command="case-start",
        question=args.query,
        entra_export=args.entra_export,
        case_id=case_id,
        case_dir=staging / "case",
        out_dir=staging / "reports",
        handoff_dir=staging / "handoffs",
        template=None,
    )
    reader = _read_single_export if getattr(args, "single_signin", False) else _read_export
    result = _case_runner()(start_args, reader)

    def published(path: str) -> str:
        return str(output / Path(path).relative_to(staging))

    result["case_path"] = published(result["case_path"])
    for receipt in [result["report_export"], *result["handoffs"]]:
        receipt["paths"] = [published(path) for path in receipt["paths"]]
    return result


def command_ask_soc(args: Namespace) -> int:
    """Publish the complete case-start directory before displaying the brief."""
    output = args.output.absolute()
    if output.exists(follow_symlinks=False) or not output.parent.is_dir():
        print('{"error":"invalid_output_directory"}', file=sys.stderr)
        return 2

    try:
        with TemporaryDirectory(dir=output.parent, prefix=".cops-case-") as temporary:
            staging = Path(temporary)
            result = _stage_case(args, staging, output)
            # Windows rename refuses any existing target. On POSIX, reserve an
            # empty directory exclusively so a concurrent caller wins safely.
            if os.name == "posix":
                output.mkdir(mode=0o700)
            try:
                staging.rename(output)
            except OSError:
                if os.name == "posix":
                    with suppress(OSError):
                        output.rmdir()
                raise
    except _ScopeMismatch:
        message = (
            "Supply a redacted export containing exactly one sign-in and no other observations. No case was created."
        )
        print(json.dumps({"status": "input_required", "message": message}) if args.json else message)
        return 2
    except FileExistsError:
        print('{"error":"invalid_output_directory"}', file=sys.stderr)
        return 2
    except OSError:
        print('{"error":"case_output_failed"}', file=sys.stderr)
        return 2
    except ImportError, ValueError, TypeError, KeyError, RecursionError, OverflowError:
        print('{"error":"invalid_local_evidence"}', file=sys.stderr)
        return 2

    result["verification_scope"] = (
        "The report cites supplied records. A snapshot digest identifies the evidence used. "
        "Source authenticity and independent case integrity remain unverified. Next actions are proposals."
    )
    if args.json:
        print(json.dumps(result, sort_keys=True, allow_nan=False))
    else:
        print(result["answer"], end="")
        print(result["verification_scope"])
        print(f"\nSaved case, report, and handoffs to {output}")
    return 0
