"""Enumerate repository sources without inspecting ignored local artifacts."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

ARCHIVE_EXCLUDES = {
    ".git",
    ".venv",
    "venv",
    "env",
    "ENV",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "build",
    "dist",
    ".tmp",
    "tmp",
}


def repository_files(root: Path, *, tracked_only: bool = False) -> list[Path]:
    """Include tracked sources and, by default, new sources without following symlinks.

    Git remains authoritative for checkouts, including tracked ignored files.
    Source archives use a conservative directory filter without needing Git.
    """
    root = root.resolve()
    candidates = None
    if (root / ".git").exists():
        command = ["git", "ls-files", "-z", "--cached"]
        if not tracked_only:
            command.extend(("--others", "--exclude-standard"))
        try:
            result = subprocess.run(command, cwd=root, capture_output=True, check=True)
        except OSError, subprocess.CalledProcessError:
            if not tracked_only:
                raise
        else:
            candidates = {root / os.fsdecode(name) for name in result.stdout.split(b"\0") if name}
    if candidates is None:
        candidates = set()
        for directory, subdirs, filenames in os.walk(root, followlinks=False):
            parent = Path(directory)
            subdirs[:] = [name for name in subdirs if name not in ARCHIVE_EXCLUDES and not (parent / name).is_symlink()]
            candidates.update(parent / name for name in filenames)
    return sorted(
        path
        for path in candidates
        if path.is_relative_to(root)
        and not any(part.is_symlink() for part in (path, *path.parents) if part != root)
        and path.is_file()
    )
