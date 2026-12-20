"""Distribution acceptance for the standalone headless COPS runtime."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path, PurePosixPath

import pytest

from tools.check_offline_wheel import assert_checkout_command_diagnostics, assert_specialist_route

ROOT = Path(__file__).resolve().parents[1]
SOC_CASE = json.loads((ROOT / "plugins/detection-hunting/soc-investigation-workbench/examples/case.json").read_text())
SOC_OBSERVATION = json.loads(
    (ROOT / "plugins/detection-hunting/soc-investigation-workbench/examples/signin-result.json").read_text()
)
ASSESSMENTS = json.loads((ROOT / "tests/fixtures/artifact_assessment_cases_v1.json").read_text())


def _runtime(tmp_path: Path, python: Path | str, *, pythonpath: str | None) -> dict:
    cwd = tmp_path / "foreign-caller"
    state = tmp_path / "state"
    cwd.mkdir(parents=True, mode=0o700)
    (tmp_path / "xdg-state").mkdir(mode=0o700)
    config = tmp_path / "runtime.json"
    config.write_text(json.dumps({"schema_version": "cops.operation-runtime/v1", "state_directory": str(state)}))
    config.chmod(0o600)
    env = {
        **os.environ,
        "COPS_RUNTIME_CONFIG": str(config),
        "PYTHONDONTWRITEBYTECODE": "1",
        "XDG_STATE_HOME": str(tmp_path / "xdg-state"),
    }
    if pythonpath is None:
        env.pop("PYTHONPATH", None)
    else:
        env["PYTHONPATH"] = pythonpath
    return {"python": str(python), "cwd": cwd, "env": env}


def _run(command: list[str], operator: dict, *, input_text: str | None = None, timeout: int = 90):
    return subprocess.run(
        command,
        input=input_text,
        text=True,
        capture_output=True,
        cwd=operator["cwd"],
        env=operator["env"],
        timeout=timeout,
        check=False,
    )


def _export(operator: dict, output: Path) -> Path:
    process = _run(
        [operator["python"], "-B", "-m", "cops.headless_export", "--output", str(output)],
        operator,
    )
    assert process.returncode == 0, (process.stdout, process.stderr)
    assert output.is_dir()
    return output


def _standalone_operator(operator: dict) -> dict:
    isolated = {**operator, "env": dict(operator["env"])}
    isolated["env"].pop("PYTHONPATH", None)
    return isolated


def _initialize_empty_capacity(bundle: Path, operator: dict) -> None:
    """Attest the fixture's private empty inventory through the exported CLI."""

    inventory_file = operator["cwd"].parent / "empty-capacity-inventory.json"
    inventory_file.write_text("[]", encoding="utf-8")
    inventory_file.chmod(0o600)
    command = [
        operator["python"],
        "-I",
        "-B",
        str(bundle / "cops_headless.py"),
        "state",
        "migrate-capacity",
        "--inventory-file",
        str(inventory_file),
    ]
    preview = _run(command, operator)
    assert preview.returncode == 0, (preview.stdout, preview.stderr)
    reviewed = json.loads(preview.stdout)["result"]
    assert reviewed["state"] == "absent"
    assert reviewed["inventory"] == []
    assert reviewed["missing_inventory"] == []
    applied = _run(
        [*command, "--apply", reviewed["inventory_digest"], "--confirm-quiesced", "--inventory-complete"],
        operator,
    )
    assert applied.returncode == 0, (applied.stdout, applied.stderr)
    receipt = json.loads(applied.stdout)["result"]
    assert receipt["state"] == "ready"
    assert receipt["applied"] is True
    assert receipt["inventory_digest"] == reviewed["inventory_digest"]


def _request(operation_id: str, arguments: dict, request_id: str) -> dict:
    return {
        "schema_version": "cops.operation-request/v1",
        "operation_id": operation_id,
        "request_id": request_id,
        "arguments": arguments,
    }


def _cli(bundle: Path, operator: dict, operation_id: str, arguments: dict, request_id: str) -> dict:
    process = _run(
        [operator["python"], "-I", "-B", str(bundle / "cops_headless.py"), "tools", "invoke", "--request", "-"],
        operator,
        input_text=json.dumps(_request(operation_id, arguments, request_id), separators=(",", ":")),
    )
    assert len(process.stdout.splitlines()) == 1, (process.returncode, process.stdout, process.stderr)
    envelope = json.loads(process.stdout)
    assert process.returncode == (0 if envelope["status"] == "succeeded" else 2), envelope
    return envelope


def _mcp(bundle: Path, operator: dict, operation_id: str, arguments: dict, identifier: int) -> dict:
    call = {
        "jsonrpc": "2.0",
        "id": identifier,
        "method": "tools/call",
        "params": {"name": operation_id.replace(".", "_"), "arguments": arguments},
    }
    process = _run(
        [operator["python"], "-I", "-B", str(bundle / "cops_headless.py"), "tools", "mcp"],
        operator,
        input_text=json.dumps(call, separators=(",", ":")) + "\n",
    )
    assert process.returncode == 0, (process.stdout, process.stderr)
    response = json.loads(process.stdout)
    assert "error" not in response, response
    return response["result"]["structuredContent"]


def _success(envelope: dict) -> dict:
    assert envelope["status"] == "succeeded", envelope
    assert envelope["error"] is None
    return envelope["result"]


def test_metadata_covers_all_catalog_packages_without_completion_claims() -> None:
    plugins = json.loads((ROOT / "catalog/plugins.json").read_text())["plugins"]
    features = json.loads((ROOT / "catalog/features.json").read_text())
    operations = json.loads((ROOT / "catalog/operations.json").read_text())
    manifests = sorted(ROOT.glob("plugins/*/*/org.cops/operations.json"))
    assert len(plugins) == len(manifests) == 23
    assert len(features["features"]) == 278
    assert len(operations["operations"]) == 28
    assert features["package_feature_complete"] is False
    assert features["unresolved_declarations"]
    assert {row["id"] for row in plugins} == {json.loads(path.read_text())["plugin_id"] for path in manifests}


@pytest.mark.parametrize("git_control_is_directory", [False, True])
def test_checkout_with_pkg_info_rejects_git_failure_before_source_walk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, git_control_is_directory: bool
) -> None:
    from cops.package_graph import PackageGraphError, source_package_files

    git_control = tmp_path / ".git"
    if git_control_is_directory:
        git_control.mkdir()
    else:
        git_control.write_text("gitdir: missing-worktree-metadata\n")
    (tmp_path / "PKG-INFO").write_text("Metadata-Version: 2.4\nName: cops\nVersion: 0.1.0\n")
    package = tmp_path / "cops"
    package.mkdir()
    (package / "untracked.py").write_text("raise AssertionError('untracked code')\n")

    def git_unavailable(*_args: object, **_kwargs: object) -> None:
        raise OSError("Git unavailable")

    monkeypatch.setattr("cops.package_graph.subprocess.run", git_unavailable)
    with pytest.raises(PackageGraphError, match="Git index"):
        source_package_files(tmp_path)


def test_package_graph_uses_checkout_index_despite_git_environment_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cops.package_graph import _git_index

    repo = tmp_path / "repo"
    repo.mkdir()
    clean_env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    subprocess.run(["git", "init", "-q", str(repo)], env=clean_env, check=True)
    package = repo / "cops"
    package.mkdir()
    (package / "reviewed.py").write_text("REVIEWED = True\n")
    (package / "unreviewed.py").write_text("UNREVIEWED = True\n")
    subprocess.run(["git", "add", "cops/reviewed.py"], cwd=repo, env=clean_env, check=True)
    alternate_index = tmp_path / "alternate-index"
    alternate_env = {**clean_env, "GIT_INDEX_FILE": str(alternate_index)}
    subprocess.run(["git", "add", "cops/unreviewed.py"], cwd=repo, env=alternate_env, check=True)

    monkeypatch.setenv("GIT_INDEX_FILE", str(alternate_index))
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "missing-git-dir"))
    monkeypatch.setenv("GIT_WORK_TREE", str(tmp_path / "foreign-work-tree"))
    index = _git_index(repo)
    assert index is not None
    assert set(index[0]) == {Path("cops/reviewed.py")}


def test_package_graph_uses_git_executable_mode_when_checkout_mode_is_unreliable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cops.package_graph import PackageGraphError, _IndexEntry, _verify_file

    relative = Path("script.py")
    data = b"print('reviewed')\n"
    (tmp_path / relative).write_bytes(data)
    (tmp_path / relative).chmod(0o644)
    digest = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    index = ({relative: _IndexEntry(mode=0o100755, oid=digest)}, "sha1")

    monkeypatch.setattr("cops.package_graph._POSIX_MODE_BITS", False)
    assert _verify_file(tmp_path, relative, index).mode == 0o755

    monkeypatch.setattr("cops.package_graph._POSIX_MODE_BITS", True)
    with pytest.raises(PackageGraphError, match="mode differs"):
        _verify_file(tmp_path, relative, index)


def test_source_export_preserves_index_mode_when_checkout_mode_is_unreliable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import cops.headless_export as exporter
    from cops.package_graph import GraphFile

    source = tmp_path / "script.py"
    data = b"print('reviewed')\n"
    source.write_bytes(data)
    source.chmod(0o644)
    graph = GraphFile(
        source=source,
        destination=PurePosixPath("cops/script.py"),
        mode=0o755,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        data=data,
    )
    monkeypatch.setattr(exporter, "source_package_files", lambda _root: (graph,))
    monkeypatch.setattr(exporter, "_required_installed_paths", lambda _paths: None)
    monkeypatch.setattr(exporter, "_SOURCE_ROOT", tmp_path)

    monkeypatch.setattr(exporter, "_POSIX_MODE_BITS", False)
    assert exporter._source_graph()[0].mode == 0o755

    monkeypatch.setattr(exporter, "_POSIX_MODE_BITS", True)
    with pytest.raises(exporter.ExportError, match="changed while exporting"):
        exporter._source_graph()


@pytest.mark.skipif(os.name == "nt", reason="requires POSIX executable mode changes")
def test_package_graph_handles_index_executable_on_windows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import cops.package_graph as graph

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    source = tmp_path / "reviewed.py"
    source.write_bytes(b"reviewed\n")
    subprocess.run(["git", "add", "reviewed.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "update-index", "--chmod=+x", "reviewed.py"], cwd=tmp_path, check=True)
    index = graph._git_index(tmp_path)
    assert index is not None
    with pytest.raises(graph.PackageGraphError, match="mode differs"):
        graph._verify_file(tmp_path, Path("reviewed.py"), index)

    monkeypatch.setattr(graph, "_POSIX_MODE_BITS", False)
    verified = graph._verify_file(tmp_path, Path("reviewed.py"), index)
    assert verified.mode == 0o755
    assert verified.data == b"reviewed\n"
    source.write_bytes(b"modified\n")
    with pytest.raises(graph.PackageGraphError, match="bytes differ"):
        graph._verify_file(tmp_path, Path("reviewed.py"), index)


def test_standalone_export_is_deterministic_and_states_consistency_not_authenticity(
    tmp_path: Path,
) -> None:
    source_operator = _runtime(tmp_path, sys.executable, pythonpath=str(ROOT))
    first = _export(source_operator, tmp_path / "bundle-a")
    second = _export(source_operator, tmp_path / "bundle-b")
    bundle_operator = _standalone_operator(source_operator)
    first_manifest = json.loads((first / "bundle-manifest.json").read_text())
    second_manifest = json.loads((second / "bundle-manifest.json").read_text())
    assert first_manifest == second_manifest
    assert first_manifest["schema_version"] == "cops.headless-bundle/v1"
    assert first_manifest["authenticity"] is False
    if os.name != "nt":
        assert stat.S_IMODE((first / "bundle-manifest.json").stat().st_mode) == 0o600
    records = first_manifest["files"]
    assert [record["path"] for record in records] == sorted(record["path"] for record in records)
    for record in records:
        path = Path(record["path"])
        assert not path.is_absolute() and ".." not in path.parts
        payload = (first / path).read_bytes()
        assert record["size"] == len(payload)
        assert record["sha256"] == hashlib.sha256(payload).hexdigest()
        assert payload == (second / path).read_bytes()
    verified = _run(
        [bundle_operator["python"], "-I", str(first / "cops_headless.py"), "--verify"],
        bundle_operator,
    )
    assert verified.returncode == 0, (verified.stdout, verified.stderr)


def test_bundle_runs_real_soc_and_assessment_outside_repository(tmp_path: Path) -> None:
    source_operator = _runtime(tmp_path, sys.executable, pythonpath=str(ROOT))
    bundle = _export(source_operator, tmp_path / "bundle")
    bundle_operator = _standalone_operator(source_operator)
    first_case = ASSESSMENTS["cases"][0]
    _success(
        _cli(
            bundle,
            bundle_operator,
            "cops.assess." + first_case["capability"],
            {"artifacts": first_case["artifacts"], "as_of": ASSESSMENTS["as_of"]},
            "assessment",
        )
    )
    calls = (
        ("cops.soc.validate", {"case": SOC_CASE}),
        ("cops.soc.next", {"case": SOC_CASE}),
        ("cops.soc.handoff", {"case": SOC_CASE, "step_id": "signin"}),
        ("cops.soc.import", {"case": SOC_CASE, "observation": SOC_OBSERVATION}),
        ("cops.soc.revise", {"case": SOC_CASE, "steps": SOC_CASE["steps"]}),
        ("cops.soc.report", {"case": SOC_CASE}),
    )
    for index, (operation_id, arguments) in enumerate(calls):
        envelope = (
            _cli(bundle, bundle_operator, operation_id, arguments, f"soc-{index}")
            if index % 2 == 0
            else _mcp(bundle, bundle_operator, operation_id, arguments, index)
        )
        _success(envelope)


def _exercise_work_run_delegation(bundle: Path, operator: dict) -> None:
    _initialize_empty_capacity(bundle, operator)
    assert (
        _success(_cli(bundle, operator, "cops.work.request", {"task": "Inspect supplied evidence"}, "work"))[
            "execution_authorized"
        ]
        is False
    )
    nested = _request("cops.work.request", {"task": "Inspect supplied evidence"}, "nested-work")
    created = _success(_cli(bundle, operator, "cops.run.create", {"request": nested}, "create"))
    run_id = created["run_id"]
    _success(_mcp(bundle, operator, "cops.run.status", {"run_id": run_id}, 20))
    _success(_cli(bundle, operator, "cops.run.resume", {"run_id": run_id}, "resume"))
    completed = _success(_mcp(bundle, operator, "cops.run.status", {"run_id": run_id}, 21))
    assert completed["state"] == "succeeded"
    prepared = _success(
        _mcp(
            bundle,
            operator,
            "cops.delegate.prepare",
            {"task": "Review supplied evidence", "scope_ref": "tenant-a"},
            22,
        )
    )
    accepted = _success(
        _cli(
            bundle,
            operator,
            "cops.delegate.accept",
            {
                "delegation_id": prepared["delegation_id"],
                "peer_response": {
                    "binding_digest": prepared["binding_digest"],
                    "scope_ref": "tenant-a",
                    "notes": ["Reviewed without execution authority."],
                },
            },
            "accept",
        )
    )
    assert accepted["state"] == "accepted"


def test_bundle_runs_work_run_and_delegation_across_cli_mcp_restart(tmp_path: Path) -> None:
    source_operator = _runtime(tmp_path, sys.executable, pythonpath=str(ROOT))
    bundle = _export(source_operator, tmp_path / "bundle")
    _exercise_work_run_delegation(bundle, _standalone_operator(source_operator))


def _review_answers(command: list[str], operator: dict, work: Path) -> tuple:
    """Compare evidence across packages while allowing paths and reuse markers to differ."""
    work.mkdir(mode=0o700)

    def ask(*args: str, expected: int = 0) -> dict:
        result = _run([*command, "ask", *args, "--json"], operator)
        assert result.returncode == expected, (result.stdout, result.stderr)
        assert "private-label" not in result.stdout + result.stderr
        return json.loads(result.stdout)

    run = str(work / "run")
    report = ask("Check whether our Sentinel and Splunk detections catch the bundled cases.", "--run-dir", run)
    suites = report["suites"]
    assert [(suite["matches"], suite["nonmatches"]) for suite in suites] == [(4, 5), (3, 3)]
    assert report["totals"]["schema_error_cases"] == 3
    cases = [suite["case_results"] for suite in suites]
    assert len({row["case_id"] for group in cases for row in group}) == 18
    assert [s["case_results"] for s in ask("--resume", run)["suites"]] == cases

    output = work / "case"
    source = ROOT / "tests/fixtures/soc_case/redacted_entra_conflict.json"
    soc = ask(
        "Was this sign-in unusual?",
        "--entra-export",
        str(source),
        "--output",
        str(output),
        "--case-id",
        "case-synthetic",
    )
    (brief,) = (output / "reports").glob("*.md")
    body = brief.read_text(encoding="utf-8")
    assert "conflicts:" in body and "unverified" in soc["verification_scope"]

    fixture = ROOT / "cops/pack_assets/inventory/foundry_gates.json"
    query = "Review this saved Foundry report"
    foundry = ask(query, "--foundry-report", str(fixture))
    assert foundry["authorization_decisions"]["deny"] == foundry["reviewed_findings"] == 1
    bad = work / "private-label.json"
    generic = ("Review this report", "--foundry-report", str(bad))
    assert ask(*generic, expected=1)["status"] == "clarification_required"
    assert ask(*generic, "--reply", "cancel")["status"] == "cancelled"
    inconsistent = json.loads(fixture.read_text(encoding="utf-8"))
    inconsistent["summary"]["total_scenarios"] = 3
    bad.write_text(json.dumps(inconsistent), encoding="utf-8")
    assert ask(query, "--foundry-report", str(bad), expected=1)["status"] == "invalid_report"
    return cases, body, soc["verification_scope"], foundry


def test_foreign_directory_wheel_exports_bundle_with_work_run_and_delegation(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    build = subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--outdir", str(dist), str(ROOT)],
        text=True,
        capture_output=True,
        timeout=180,
        check=False,
    )
    assert build.returncode == 0, (build.stdout, build.stderr)
    venv = tmp_path / "venv"
    assert subprocess.run([sys.executable, "-m", "venv", str(venv)], check=False).returncode == 0
    python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    wheel = next(dist.glob("*.whl"))
    # The push gate exposes the checkout on PYTHONPATH; pip must inspect the venv alone.
    install = subprocess.run(
        [str(python), "-I", "-m", "pip", "install", "--no-deps", "--no-index", str(wheel)],
        text=True,
        capture_output=True,
        timeout=90,
        check=False,
    )
    assert install.returncode == 0, (install.stdout, install.stderr)
    installed_operator = _runtime(tmp_path / "installed", python, pythonpath=None)
    cops = venv / ("Scripts/cops.exe" if os.name == "nt" else "bin/cops")
    assert_checkout_command_diagnostics(cops, installed_operator["cwd"])
    assert_specialist_route(cops, installed_operator["cwd"])
    bundle = _export(installed_operator, tmp_path / "wheel-bundle")
    wheel_answers = _review_answers([str(cops)], installed_operator, tmp_path / "wheel-review")
    standalone = [sys.executable, "-I", "-B", str(bundle / "cops_headless.py")]
    assert (
        _review_answers(standalone, _standalone_operator(installed_operator), tmp_path / "bundle-review")
        == wheel_answers
    )
    _exercise_work_run_delegation(bundle, _standalone_operator(installed_operator))


def test_bundle_verification_rejects_tampering_before_import(tmp_path: Path) -> None:
    source_operator = _runtime(tmp_path, sys.executable, pythonpath=str(ROOT))
    bundle = _export(source_operator, tmp_path / "bundle")
    bundle_operator = _standalone_operator(source_operator)
    marker = tmp_path / "imported"
    target = bundle / "cops/__init__.py"
    target.write_text(target.read_text() + f"\nopen({str(marker)!r}, 'w').write('bad')\n")
    rejected = _run(
        [bundle_operator["python"], "-I", str(bundle / "cops_headless.py"), "--verify"],
        bundle_operator,
    )
    assert rejected.returncode != 0
    assert not marker.exists()
    assert "Traceback" not in rejected.stdout + rejected.stderr


def test_direct_launcher_rejects_unreviewed_import_before_it_runs(tmp_path: Path) -> None:
    source_operator = _runtime(tmp_path, sys.executable, pythonpath=str(ROOT))
    bundle = _export(source_operator, tmp_path / "bundle")
    bundle_operator = _standalone_operator(source_operator)
    marker = tmp_path / "poison-import-ran"
    (bundle / "hashlib.py").write_text(f"open({str(marker)!r}, 'w').write('ran')\n")
    rejected = _run(
        [bundle_operator["python"], str(bundle / "cops_headless.py"), "--verify"],
        bundle_operator,
    )
    assert rejected.returncode != 0
    assert not marker.exists()
    assert "Traceback" not in rejected.stdout + rejected.stderr


def test_launcher_requires_isolation_when_external_pythonpath_is_poisoned(tmp_path: Path) -> None:
    source_operator = _runtime(tmp_path, sys.executable, pythonpath=str(ROOT))
    bundle = _export(source_operator, tmp_path / "bundle")
    poison = tmp_path / "external-pythonpath"
    poison.mkdir()
    marker = tmp_path / "external-import-ran"
    (poison / "hashlib.py").write_text(f"open({str(marker)!r}, 'w').write('ran')\n")
    bundle_operator = {**source_operator, "env": {**source_operator["env"], "PYTHONPATH": str(poison)}}
    rejected = _run([bundle_operator["python"], str(bundle / "cops_headless.py"), "--verify"], bundle_operator)
    assert rejected.returncode != 0
    assert "python -I" in rejected.stderr
    assert not marker.exists()
    accepted = _run([bundle_operator["python"], "-I", str(bundle / "cops_headless.py"), "--verify"], bundle_operator)
    assert accepted.returncode == 0, (accepted.stdout, accepted.stderr)
    assert not marker.exists()


def test_bundle_verification_requires_sorted_inventory(tmp_path: Path) -> None:
    source_operator = _runtime(tmp_path, sys.executable, pythonpath=str(ROOT))
    bundle = _export(source_operator, tmp_path / "bundle")
    bundle_operator = _standalone_operator(source_operator)
    manifest_path = bundle / "bundle-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["files"].reverse()
    canonical_records = json.dumps(manifest["files"], sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    manifest["inventory_sha256"] = hashlib.sha256(canonical_records).hexdigest()
    manifest_path.write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")))
    rejected = _run(
        [bundle_operator["python"], "-I", str(bundle / "cops_headless.py"), "--verify"],
        bundle_operator,
    )
    assert rejected.returncode != 0
    assert "Traceback" not in rejected.stdout + rejected.stderr


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO requires POSIX")
def test_bundle_manifest_fifo_and_symlink_are_rejected_without_reading(tmp_path: Path) -> None:
    source_operator = _runtime(tmp_path, sys.executable, pythonpath=str(ROOT))
    bundle = _export(source_operator, tmp_path / "bundle")
    bundle_operator = _standalone_operator(source_operator)
    manifest_path = bundle / "bundle-manifest.json"
    manifest_path.unlink()
    fifo = tmp_path / "blocked-manifest"
    os.mkfifo(fifo)
    for candidate in (fifo, manifest_path):
        if candidate == manifest_path:
            manifest_path.symlink_to(fifo)
        else:
            os.mkfifo(manifest_path)
        rejected = _run(
            [bundle_operator["python"], "-I", str(bundle / "cops_headless.py"), "--verify"],
            bundle_operator,
            timeout=3,
        )
        assert rejected.returncode != 0
        assert "Traceback" not in rejected.stdout + rejected.stderr
        manifest_path.unlink()


def test_bundle_manifest_oversize_and_hardlink_are_rejected(tmp_path: Path) -> None:
    source_operator = _runtime(tmp_path, sys.executable, pythonpath=str(ROOT))
    bundle = _export(source_operator, tmp_path / "bundle")
    bundle_operator = _standalone_operator(source_operator)
    manifest_path = bundle / "bundle-manifest.json"
    original = manifest_path.read_bytes()
    with manifest_path.open("wb") as stream:
        stream.truncate(16 * 1024 * 1024 + 1)
    oversized = _run(
        [bundle_operator["python"], "-I", str(bundle / "cops_headless.py"), "--verify"],
        bundle_operator,
    )
    assert oversized.returncode != 0
    assert "Traceback" not in oversized.stdout + oversized.stderr
    manifest_path.unlink()
    linked = tmp_path / "linked-manifest"
    linked.write_bytes(original)
    os.link(linked, manifest_path)
    rejected = _run(
        [bundle_operator["python"], "-I", str(bundle / "cops_headless.py"), "--verify"],
        bundle_operator,
    )
    assert rejected.returncode != 0
    assert "Traceback" not in rejected.stdout + rejected.stderr


def test_export_rejects_unsafe_destinations_without_partial_writes(tmp_path: Path) -> None:
    operator = _runtime(tmp_path, sys.executable, pythonpath=str(ROOT))
    existing = tmp_path / "existing"
    existing.mkdir()
    marker = existing / "owned"
    marker.write_text("unchanged")
    for destination in (Path("relative-bundle"), existing, ROOT / "cops/exported-bundle"):
        process = _run(
            [operator["python"], "-B", "-m", "cops.headless_export", "--output", str(destination)],
            operator,
        )
        assert process.returncode != 0
    assert marker.read_text() == "unchanged"
    assert not (operator["cwd"] / "relative-bundle").exists()
    assert not (ROOT / "cops/exported-bundle").exists()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO requires POSIX")
def test_source_and_wheel_readers_reject_fifo_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "package-input.py"
    os.mkfifo(fifo)
    code = """
from pathlib import Path
from cops.package_graph import PackageGraphError, _read_regular as read_source
from cops.headless_export import ExportError, _read_regular as read_wheel
root = Path(__import__('sys').argv[1])
for reader, error in ((read_source, PackageGraphError), (read_wheel, ExportError)):
    try:
        reader(root / 'package-input.py', root)
    except error:
        continue
    raise AssertionError('FIFO was accepted')
"""
    operator = _runtime(tmp_path, sys.executable, pythonpath=str(ROOT))
    process = _run([operator["python"], "-B", "-c", code, str(tmp_path)], operator, timeout=3)
    assert process.returncode == 0, (process.stdout, process.stderr)


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes are required")
@pytest.mark.parametrize(
    ("relative", "mode"),
    (
        ("cops/__init__.py", 0o666),
        ("cops_headless.py", 0o777),
        ("bundle-manifest.json", 0o644),
        ("bundle-manifest.json", 0o666),
    ),
)
def test_bundle_verification_rejects_writable_file_modes(tmp_path: Path, relative: str, mode: int) -> None:
    source_operator = _runtime(tmp_path, sys.executable, pythonpath=str(ROOT))
    bundle = _export(source_operator, tmp_path / "bundle")
    bundle_operator = _standalone_operator(source_operator)
    (bundle / relative).chmod(mode)
    rejected = _run(
        [bundle_operator["python"], "-I", str(bundle / "cops_headless.py"), "--verify"],
        bundle_operator,
    )
    assert rejected.returncode != 0
    assert "Traceback" not in rejected.stdout + rejected.stderr
