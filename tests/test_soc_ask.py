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
