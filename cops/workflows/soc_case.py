"""First-response adapter for the local SOC case-start operation."""

import json
import sys
from argparse import Namespace
from contextlib import suppress
from functools import cache
from importlib import import_module
from importlib.util import module_from_spec, spec_from_file_location
from uuid import uuid4

from cops.catalog import ROOT
from cops.pack_assets.soc.review import read_json


@cache
def _case_runner():
    # Load the reviewed package from the checkout or wheel. Do not add the
    # caller's working directory or evidence directory to the import path.
    package = ROOT / "plugins/detection-hunting/soc-investigation-workbench/investigationwb"
    name = f"{__package__}._soc_investigation"
    spec = spec_from_file_location(name, package / "__init__.py", submodule_search_locations=[str(package)])
    if spec is None or spec.loader is None:
        raise ImportError("SOC workbench package is unavailable.")
    module = module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return import_module(f"{name}.case_commands").run_case_command


def command_ask_soc(args: Namespace) -> int:
    """Save the ordinary case-start artifacts and display its default brief."""
    output = args.output.absolute()
    try:
        output.mkdir(mode=0o700)
    except OSError:
        print('{"error":"invalid_output_directory"}', file=sys.stderr)
        return 2

    case_id = f"case-{uuid4().hex}" if args.case_id is None else args.case_id
    start_args = Namespace(
        command="case-start",
        question=args.query,
        entra_export=args.entra_export,
        case_id=case_id,
        case_dir=output / "case",
        out_dir=output / "reports",
        handoff_dir=output / "handoffs",
        template=None,
    )
    try:
        result = _case_runner()(start_args, read_json)
    except (ImportError, ValueError, TypeError, KeyError, OSError, RecursionError, OverflowError):
        # Case-start validates before saving. Remove only an empty directory
        # created for this invocation, leaving any saved evidence intact.
        with suppress(OSError):
            output.rmdir()
        print('{"error":"invalid_local_evidence"}', file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, sort_keys=True, allow_nan=False))
    else:
        print(result["answer"], end="")
        print(f"\nSaved case, report, and handoffs to {output}")
    return 0
