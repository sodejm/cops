"""Owner-only, immutable local exports for SOC case reports."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

from .reports import ReportError, render_json, render_markdown


def write_report_version(out_dir: Path, report: Mapping[str, object]) -> dict[str, object]:
    """Write both presentations or accept an exact retry without changing either."""
    report_id = report.get("report_id")
    revision = report.get("revision")
    if not isinstance(report_id, str) or not report_id.startswith("report-") or not report_id[7:].isalnum():
        raise ReportError("report_id: invalid report alias")
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise ReportError("revision: must be a positive integer")
    json_bytes = render_json(report).encode("utf-8")
    markdown_bytes = render_markdown(report).encode("utf-8")
    if max(len(json_bytes), len(markdown_bytes)) > 8 * 1024 * 1024:
        raise ReportError("report export exceeds 8 MiB")
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not out_dir.is_dir() or out_dir.is_symlink():
        raise ReportError("report directory must be a real directory")
    stem = f"{report_id}-r{revision:04d}"
    files = {out_dir / f"{stem}.json": json_bytes, out_dir / f"{stem}.md": markdown_bytes}
    existing = [path.exists() or path.is_symlink() for path in files]
    if any(existing):
        if not all(existing) or not all(
            path.is_file() and not path.is_symlink() and path.read_bytes() == content for path, content in files.items()
        ):
            raise ReportError("report path contains incomplete or different content")
        return {
            "status": "unchanged",
            "report_id": report_id,
            "revision": revision,
            "paths": [str(path) for path in files],
        }
    written: list[Path] = []
    try:
        for path, content in files.items():
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            # Roll back even a partial export if a write, flush or sync fails.
            written.append(path)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
    except BaseException:
        for path in written:
            path.unlink(missing_ok=True)
        raise
    return {"status": "written", "report_id": report_id, "revision": revision, "paths": [str(path) for path in files]}
