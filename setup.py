"""Build COPS distributions from the verified, closed source graph."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py
from setuptools.command.sdist import sdist as _sdist

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cops.package_graph import source_package_files  # noqa: E402


class build_py(_build_py):
    """Populate the installed package from verified source bytes."""

    def run(self) -> None:
        graph = source_package_files(ROOT)
        package_root = Path(self.build_lib) / "cops"
        if package_root.exists():
            shutil.rmtree(package_root)
        for item in graph:
            target = Path(self.build_lib).joinpath(*item.destination.parts)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            target.write_bytes(item.data)
            os.chmod(target, item.mode)

    def get_outputs(self, include_bytecode: int = 1) -> list[str]:
        return [str(Path(self.build_lib).joinpath(*item.destination.parts)) for item in source_package_files(ROOT)]


class sdist(_sdist):
    """Include the same reviewed source assets in source distributions."""

    def make_release_tree(self, base_dir: str, files: list[str]) -> None:
        graph = source_package_files(ROOT)
        reviewed = {str(item.source.relative_to(ROOT)) for item in graph}
        outside_package = {file for file in files if Path(file).parts[:1] != ("cops",)}
        super().make_release_tree(base_dir, sorted(outside_package.union(reviewed)))


setup(cmdclass={"build_py": build_py, "sdist": sdist})
