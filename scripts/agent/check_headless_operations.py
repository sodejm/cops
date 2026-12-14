#!/usr/bin/env python3
"""Generate or check deterministic headless operation metadata."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cops.headless_metadata import synchronize, validate_installed_metadata  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="write generated metadata instead of checking it")
    args = parser.parse_args()
    stale = synchronize(ROOT, check=not args.write)
    if stale and not args.write:
        print(json.dumps({"status": "stale", "paths": stale}, sort_keys=True))
        return 1
    print(json.dumps(validate_installed_metadata(ROOT), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
