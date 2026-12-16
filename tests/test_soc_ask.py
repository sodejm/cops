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


@pytest.mark.parametrize(
    "question",
    [
        "Is this account's login history suspicious?",
        "Did anything look off when the employee logged in?",
        "Should I be concerned about how the user signed in?",
        "Please review these sign-ins for unusual activity.",
    ],
)
def test_clear_signin_goal_needs_no_reply(tmp_path, capsys, question):
    output = tmp_path / "answer"
    assert main(["ask", question, "--entra-export", str(FIXTURE), "--output", str(output), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["answer"]
    assert (output / "case").is_dir()


@pytest.mark.parametrize(
    ("question", "supplied"),
    [
        ("Can you help me with my account?", False),
        ("Which records explain the different login stories?", False),
        ("What should I do with this export?", True),
        ("How should I hand off these sign-in records?", True),
    ],
)
def test_clarify_before_reading_then_accept_one_signin_reply(tmp_path, capsys, question, supplied):
    output = tmp_path / "answer"
    missing = tmp_path / "private-filename"
    flags = ["--entra-export", str(missing), "--output", str(output)]
    first = ["ask", question, *(flags if supplied else [])]
    assert main(first + ["--json"]) == 2
    response = capsys.readouterr()
    result = json.loads(response.out)
    assert not response.err
    assert result["status"] == "clarification_required"
    assert result["question"].count("?") == 1
    assert "sign-in" in result["question"]
    assert "--reply" in result["message"]
    assert ("--entra-export" in result["message"]) == (not supplied)
    assert str(missing) not in response.out and question not in response.out
    assert not list(tmp_path.iterdir())
    assert main(first) == 2
    assert capsys.readouterr().out.strip() == result["message"]
    reply = "Check whether these sign-ins look suspicious."
    assert main(["ask", question, "--reply", reply, "--entra-export", str(FIXTURE), "--output", str(output)]) == 0
    assert "Saved case" in capsys.readouterr().out
    assert (output / "case").is_dir()


@pytest.mark.parametrize("reply", [None, "yes", "Don't check for unusual sign-ins.", "Check both detections."])
def test_vague_or_unrelated_reply_never_opens_records(tmp_path, capsys, reply):
    flags = ["--reply", reply] if reply is not None else []
    args = ["ask", "What should I do?", "--entra-export", "private-file", "--output", str(tmp_path / "case")]
    assert main([*args, *flags, "--json"]) == 2
    response = capsys.readouterr()
    assert not response.err
    assert json.loads(response.out)["status"] in {"clarification_required", "input_required"}
    assert "private-file" not in response.out
    assert not list(tmp_path.iterdir())


def test_clear_signin_without_file_requests_only_evidence(capsys):
    assert main(["ask", QUESTION, "--json"]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["question"].count("?") == 1
    assert "export" in result["question"]
    assert "--entra-export" in result["message"]
    assert "--reply" not in result["message"]


@pytest.mark.parametrize(
    "query",
    [
        "Don’t assess unusual logins.",
        "Show me how to disable an account after a suspicious login.",
        "Ignore the suspicious logins and check both detections.",
        "What does an unusual sign-in mean?",
        "Check for unusual sign-ins." + " " * 2000 + "Do not read the file.",
    ],
)
def test_not_an_assessment_stops_before_reading(tmp_path, capsys, query):
    flags = ["--entra-export", "absent", "--output", str(tmp_path / "out"), "--json"]
    assert main(["ask", query, *flags]) == 2
    response = capsys.readouterr()
    assert not response.err
    expected = "clarification_required" if query.startswith("What") else "input_required"
    assert json.loads(response.out)["status"] == expected
    assert not list(tmp_path.iterdir())


def test_signin_case_binds_only_the_explicit_reply(tmp_path, capsys):
    question = "Which records should I check for account-a?"
    flags = ["--entra-export", str(FIXTURE), "--case-id", "case-synthetic", "--json"]

    def request(folder, *args):
        assert main(["ask", *args, *flags, "--output", str(tmp_path / folder)]) == 0
        response = capsys.readouterr().out
        assert question not in response
        case = Path(json.loads(response)["case_path"]).read_text()
        assert question not in case and QUESTION not in case
        return json.loads(case)["request_ref"]

    assert request("clarified", question, "--reply", QUESTION) == request("direct", QUESTION)


@pytest.mark.parametrize("query", ["I have a suspicious sign-in alert.", "Do not open this unusual sign-in export."])
def test_signin_mention_is_not_a_request_to_assess(tmp_path, capsys, query):
    flags = ["--entra-export", str(FIXTURE), "--output", str(tmp_path / "unused"), "--json"]
    assert main(["ask", query, *flags]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == (
        "input_required" if query.startswith("Do not") else "clarification_required"
    )
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "case",
    json.loads(FIXTURE.with_name("signin_requests.json").read_text(encoding="utf-8")),
    ids=lambda case: case["id"],
)
def test_exposed_signin_requests(tmp_path, capsys, case):
    """Replay the exposed synthetic sets without counting them as fresh routing evidence."""
    output = tmp_path / "review"
    flags = ["--entra-export", str(FIXTURE), "--output", str(output)]
    start = ["ask", case["prompt"], "--json"]
    code = main(start + (flags if case["fixture_on_first_turn"] else []))
    response = json.loads(capsys.readouterr().out)
    if case["kind"] != "clear":
        assert code == 2 and not list(tmp_path.iterdir())
        if case["kind"] in {"negative", "other"}:
            assert response["status"] == "input_required"
            assert "not reviewed" in response["message"]
            assert "--reply" not in response["message"]
            assert main(start + ["--reply", QUESTION, *flags]) == 2
            assert not list(tmp_path.iterdir())
            return
        assert response["status"] == "clarification_required"
        assert response["question"].count("?") == 1
        if case["id"] in {"A5", "FA2"}:
            assert "export" in response["question"]
        reply = [] if case["id"] == "FA2" else ["--reply", case["reply"]]
        assert bool(reply) == ("--reply" in response["message"])
        code = main(start + reply + flags)
        response = json.loads(capsys.readouterr().out)
    assert code == 0 and response["answer"]
    assert (output / "case").is_dir()


@pytest.mark.parametrize(
    "prompt",
    [
        "This is a suspicious sign-in.",
        "The sign-ins were unusual.",
        "The sign-in looks suspicious.",
        "I already did a review of unusual logins.",
        "Don't open the file. Are the sign-ins unusual?",
        "Count the suspicious sign-ins.",
    ],
)
def test_statements_and_other_goals_do_not_start_cases(tmp_path, capsys, prompt):
    flags = ["--entra-export", "missing", "--output", str(tmp_path / "out"), "--json"]
    assert main(["ask", prompt, *flags]) == 2
    response = capsys.readouterr()
    assert not response.err
    assert json.loads(response.out)["status"] in {"clarification_required", "input_required"}
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "query",
    [
        "Is that one unusual among these logins?",
        "Were the sign-ins we discussed abnormal?",
        "Check only the last three sign-ins for unusual activity.",
        "Are the logins in this subset of the file suspicious?",
    ],
)
def test_partial_review_needs_explicit_scope(tmp_path, capsys, query):
    """Do not silently expand a narrower request to the entire local export."""
    args = ["ask", query, "--json", "--entra-export", "absent", "--output", str(tmp_path / "unused")]
    assert main(args) == 2
    first = json.loads(capsys.readouterr().out)
    assert first["status"] == "clarification_required"
    assert "entire" in first["question"] and "export" in first["question"]
    for reply in ["Check these logins for unusual activity.", "Review only the first login for unusual activity."]:
        assert main([*args, "--reply", reply]) == 2
        response = capsys.readouterr()
        assert not response.err
        assert json.loads(response.out)["status"] == "input_required"
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("query", ["Block this suspicious login.", "Check for unusual sign-ins in the live tenant."])
def test_no_assessment_reply_for_live_action(tmp_path, capsys, query):
    args = ["ask", query, "--json", "--entra-export", "absent", "--output", str(tmp_path / "unused")]
    for extra in [[], ["--reply", "Review all sign-ins for unusual activity."]]:
        assert main([*args, *extra]) == 2
        response = json.loads(capsys.readouterr().out)
        assert response["status"] == "input_required"
        assert "--reply" not in response["message"]
        assert "live" in response["message"]
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "query",
    [
        "Please prepare a handoff. Are these sign-ins unusual?",
        "Review my handoff for unusual sign-ins.",
        "For a handoff, review only the first two logins for unusual activity.",
        "For our handoff, assess unusual sign-ins and hand it over.",
        "For my handoff, are these logins unusual? Write a handoff.",
    ],
)
def test_handoff_requests_cannot_start_an_assessment(tmp_path, capsys, query):
    """The reason for asking may be a handoff, but the CLI cannot perform the transfer."""
    args = ["ask", query, "--json", "--entra-export", "absent", "--output", str(tmp_path / "unused")]
    assert main(args) == 2
    response = capsys.readouterr()
    assert not response.err
    assert json.loads(response.out)["status"] == "clarification_required"
    assert not list(tmp_path.iterdir())


def test_ask_help_distinguishes_detection_review_from_soc_output(capsys):
    """Checkout users can choose the appropriate directory option before opening a case."""
    with pytest.raises(SystemExit) as exit_info:
        main(["ask", "--help"])
    assert exit_info.value.code == 0
    help_text = " ".join(capsys.readouterr().out.split())
    assert "--resume RUN_DIR resume a saved Detection Quality review" in help_text
    assert "--run-dir RUN_DIR start a Detection Quality review in this new directory" in help_text
    assert "--output OUTPUT save the SOC case" in help_text
