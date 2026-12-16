"""A one-event reply must never expand into a multi-record case."""

import json
from pathlib import Path

import pytest

from cops.cli import main
from cops.workflows import soc_case

FIXTURE = Path(__file__).parent / "fixtures/soc_case/redacted_entra_conflict.json"
SCOPE = "Should I check one sign-in or the entire export for unusual activity?"
REPLY = "Check whether the single sign-in in the supplied file was unusual."


def _ask(tmp_path, question=SCOPE, reply=REPLY):
    """Exercise a clarification against a private synthetic export."""
    return main(
        [
            "ask",
            question,
            "--reply",
            reply,
            "--json",
            "--entra-export",
            str(tmp_path / "input.json"),
            "--output",
            str(tmp_path / "case"),
        ]
    )


def _export(tmp_path, count):
    """Limit the fixture to the specified number of observations."""
    data = json.loads(FIXTURE.read_text())
    data["observations"] = data["observations"][:count]
    path = tmp_path / "input.json"
    path.write_text(json.dumps(data))
    return path


def test_single_reply_reads_one_snapshot(tmp_path, capsys, monkeypatch):
    path = _export(tmp_path, 1)
    read = soc_case.read_json
    calls = []

    def replace_after_read(source):
        calls.append(source)
        snapshot = read(source)
        path.write_bytes(FIXTURE.read_bytes())
        return snapshot

    monkeypatch.setattr(soc_case, "read_json", replace_after_read)
    assert _ask(tmp_path) == 0
    result = json.loads(capsys.readouterr().out)
    assert calls == [path]
    assert "Disposition: Unresolved" in result["answer"]
    case = json.loads(Path(result["case_path"]).read_text())
    assert len(case["evidence"]["observations"]) == 1


@pytest.mark.parametrize("count", [0, 2])
def test_single_reply_requires_exactly_one_signin(tmp_path, capsys, count):
    path = _export(tmp_path, count)
    assert _ask(tmp_path) == 2
    response = capsys.readouterr()
    assert not response.err
    result = json.loads(response.out)
    assert result["status"] == "input_required" and "question" not in result
    assert "exactly one sign-in" in result["message"]
    assert list(tmp_path.iterdir()) == [path]


def test_invalid_export_is_not_a_scope_mismatch(tmp_path, capsys):
    path = _export(tmp_path, 2)
    path.write_text(path.read_text().replace("tenant-a", "private input"))
    assert _ask(tmp_path) == 2
    response = capsys.readouterr()
    assert not response.out
    assert json.loads(response.err) == {"error": "invalid_local_evidence"}
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("question", ["Do not review the login.", "Count these sign-ins."])
def test_single_reply_cannot_override_refusal_or_unrelated_task(tmp_path, capsys, question):
    assert _ask(tmp_path, question) == 2
    response = capsys.readouterr()
    assert not response.err
    assert json.loads(response.out)["status"] == "input_required"
    assert not list(tmp_path.iterdir())


def test_one_device_record_cannot_substitute_for_signin(tmp_path, capsys):
    path = _export(tmp_path, 1)
    data = json.loads(path.read_text())
    data["coverage"][1]["status"] = "complete"
    data["observations"][0]["source"] = "entra-device"
    path.write_text(json.dumps(data))
    assert _ask(tmp_path) == 2
    assert "exactly one sign-in" in json.loads(capsys.readouterr().out)["message"]
    assert list(tmp_path.iterdir()) == [path]


def test_direct_single_signin_never_broadens_scope(tmp_path, capsys):
    path = _export(tmp_path, 2)
    assert main(["ask", REPLY, "--entra-export", str(path), "--output", str(tmp_path / "case")]) == 2
    response = capsys.readouterr()
    assert not response.err and "specific sign-in" in response.out
    assert response.out.count("?") == 1
    assert main(["ask", REPLY, "--reply", REPLY, "--entra-export", str(path), "--output", str(tmp_path / "case")]) == 2
    assert "exactly one sign-in" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == [path]
