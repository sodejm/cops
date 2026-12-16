"""CLI acceptance and conflict handling for explicit SOC evidence intake."""

import json
import os
from pathlib import Path

import pytest

from cops.cli import main

FIXTURE = Path(__file__).parent / "fixtures/soc_case/redacted_entra_conflict.json"
QUESTION = "Was this sign-in unusual?"
EVIDENCE_FLAGS = ["--entra-export", "{fixture}", "--output", "{output}"]


def test_ask_displays_the_default_brief_and_uses_an_explicit_alias(tmp_path, capsys):
    output = tmp_path / "review"
    assert (
        main(
            [
                "ask",
                QUESTION,
                "--entra-export",
                str(FIXTURE),
                "--output",
                str(output),
                "--case-id",
                "case-synthetic",
            ]
        )
        == 0
    )
    response = capsys.readouterr()
    (report_path,) = (output / "reports").glob("*.md")
    assert response.out.startswith(report_path.read_text())
    assert "case-synthetic" in response.out
    assert f"Saved case, report, and handoffs to {output}" in response.out
    assert not response.err
    if os.name == "posix":
        assert output.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize(
    ("arguments", "expected"),
    [
        ([QUESTION, "--output", "{output}"], "requires both"),
        ([QUESTION, "--entra-export", "{fixture}"], "requires both"),
        ([QUESTION, "--case-id", "case-synthetic"], "requires both"),
        (EVIDENCE_FLAGS, "query --resume is required"),
        ([QUESTION, "--reply", "yes", *EVIDENCE_FLAGS], "cannot be combined"),
        ([QUESTION, "--run-dir", "{output}", *EVIDENCE_FLAGS], "cannot be combined"),
        (["--resume", "{output}", *EVIDENCE_FLAGS], "cannot be combined"),
    ],
)
def test_ask_rejects_partial_or_mixed_flags(tmp_path, capsys, arguments, expected):
    output = tmp_path / "review"
    expanded = [argument.format(output=output, fixture=FIXTURE) for argument in arguments]
    with pytest.raises(SystemExit) as exc:
        main(["ask", *expanded])
    assert exc.value.code == 2
    assert expected in capsys.readouterr().err
    assert not output.exists()


def test_ask_rejects_invalid_evidence_without_artifacts_or_echo(tmp_path, capsys):
    export = tmp_path / "synthetic-invalid.json"
    export.write_text('{"synthetic-marker": true, "synthetic-marker": true}')
    output = tmp_path / "review"
    assert (
        main(
            [
                "ask",
                QUESTION,
                "--entra-export",
                str(export),
                "--output",
                str(output),
                "--json",
            ]
        )
        == 2
    )
    response = capsys.readouterr()
    assert not response.out
    assert json.loads(response.err) == {"error": "invalid_local_evidence"}
    assert not output.exists()


def test_ask_requires_a_new_output_directory(tmp_path, capsys):
    output = tmp_path / "review"
    output.mkdir()
    sentinel = output / "existing"
    sentinel.write_bytes(b"existing")
    assert main(["ask", QUESTION, "--entra-export", str(FIXTURE), "--output", str(output)]) == 2
    assert json.loads(capsys.readouterr().err) == {"error": "invalid_output_directory"}
    assert list(output.iterdir()) == [sentinel]
    assert sentinel.read_bytes() == b"existing"


@pytest.mark.parametrize("failure", [1, 2, 3, 5, 9, 15])
def test_interrupted_ask_allows_same_path_retry(tmp_path, capsys, monkeypatch, failure):
    output = tmp_path / "review"
    args = ["ask", QUESTION, "--entra-export", str(FIXTURE), "--output", str(output), "--json"]
    fsync = os.fsync
    calls = 0

    def interrupt(fd):
        nonlocal calls
        calls += 1
        if calls == failure:
            raise OSError(28, "simulated full disk")
        return fsync(fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", interrupt)
        assert main(args) == 2
    response = capsys.readouterr()
    assert not response.out
    assert json.loads(response.err) == {"error": "case_output_failed"}
    assert not list(tmp_path.iterdir())

    assert main(args) == 0
    result = json.loads(capsys.readouterr().out)
    paths = [result["case_path"], *result["report_export"]["paths"]]
    assert len(result["handoffs"]) == 6
    for handoff in result["handoffs"]:
        paths.extend(handoff["paths"])
    assert len(set(paths)) == 15
    assert all(Path(path).is_relative_to(output) and Path(path).is_file() for path in paths)


def test_ask_does_not_replace_a_concurrent_destination(tmp_path, capsys, monkeypatch):
    output = tmp_path / "review"
    args = ["ask", QUESTION, "--entra-export", str(FIXTURE), "--output", str(output)]
    fsync = os.fsync

    def concurrent_writer(fd):
        output.mkdir(exist_ok=True)
        return fsync(fd)

    monkeypatch.setattr(os, "fsync", concurrent_writer)
    assert main(args) == 2
    assert json.loads(capsys.readouterr().err) == {"error": "invalid_output_directory"}
    assert list(tmp_path.iterdir()) == [output]
    assert not list(output.iterdir())


def test_ask_cleans_reservation_after_failed_publish(tmp_path, capsys, monkeypatch):
    output = tmp_path / "review"

    def interrupt(source, target):
        assert target == output
        raise OSError("publish failed")

    monkeypatch.setattr(Path, "rename", interrupt)
    assert main(["ask", QUESTION, "--entra-export", str(FIXTURE), "--output", str(output)]) == 2
    assert json.loads(capsys.readouterr().err) == {"error": "case_output_failed"}
    assert not list(tmp_path.iterdir())
