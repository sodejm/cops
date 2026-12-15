from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import NoReturn

import pytest

from cops import operations_lifecycle
from cops.orchestration_store import RunStoreError


class _ExplodingPath:
    def resolve(self, *, strict: bool = False) -> NoReturn:
        del strict
        pytest.fail("the unsupported platform must fail before filesystem access")


def test_native_windows_scope_fails_closed_before_filesystem_or_git(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected_git_lookup(*args: object, **kwargs: object) -> NoReturn:
        del args, kwargs
        pytest.fail("the unsupported platform must fail before Git lookup")

    monkeypatch.setattr(operations_lifecycle, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(operations_lifecycle.shutil, "which", unexpected_git_lookup)
    monkeypatch.setattr(operations_lifecycle.subprocess, "run", unexpected_git_lookup)

    with pytest.raises(RunStoreError, match="shared capacity scope is unavailable"):
        operations_lifecycle._trusted_git_binary()
    with pytest.raises(RunStoreError, match="shared capacity scope is unavailable"):
        operations_lifecycle._capacity_scope_root(_ExplodingPath())  # type: ignore[arg-type]


@pytest.mark.skipif(os.name != "posix", reason="POSIX trust policy")
def test_posix_git_scope_uses_only_the_authenticated_binary_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    subprocess.run(
        ["git", "init", "--quiet", os.fspath(checkout)],
        check=True,
        capture_output=True,
        text=True,
    )
    nested = checkout / "nested"
    nested.mkdir(mode=0o700)

    real_run = operations_lifecycle.subprocess.run
    observed_env: dict[str, str] = {}

    def recording_run(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        env = kwargs.get("env")
        assert isinstance(env, dict)
        observed_env.update(env)
        return real_run(*args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(operations_lifecycle.subprocess, "run", recording_run)

    assert operations_lifecycle._capacity_scope_root(nested) == checkout.resolve()
    trusted_git = operations_lifecycle._trusted_git_binary()
    assert observed_env["PATH"] == os.path.dirname(trusted_git)
    assert Path(observed_env["PATH"]).is_absolute()


@pytest.mark.skipif(os.name != "posix", reason="POSIX trust policy")
def test_posix_git_resolver_rejects_relative_candidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(operations_lifecycle.shutil, "which", lambda *args, **kwargs: "git")

    with pytest.raises(RunStoreError, match="shared capacity scope is unavailable"):
        operations_lifecycle._trusted_git_binary()


@pytest.mark.skipif(os.name != "posix", reason="POSIX trust policy")
def test_posix_git_resolver_rejects_writable_candidate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    candidate = tmp_path / "git"
    candidate.write_text("#!/bin/sh\n", encoding="utf-8")
    candidate.chmod(stat.S_IRWXU | stat.S_IRWXG | stat.S_IRWXO)
    monkeypatch.setattr(operations_lifecycle.shutil, "which", lambda *args, **kwargs: candidate)

    with pytest.raises(RunStoreError, match="shared capacity scope is unavailable"):
        operations_lifecycle._trusted_git_binary()
