"""CLI acceptance and conflict handling for explicit SOC evidence intake."""

import json
import os
from pathlib import Path

import pytest

from cops.cli import main
from cops.workflows.signin_intake import requests_single_signin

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
    assert "independent case integrity remain unverified" in response.out
    assert "conflicts:" in response.out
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
        "Does that sign-in look like something I should follow up on?",
        "Is this login worth following up on?",
        "Does the sign-in warrant a follow-up?",
        "I don’t recognise this login. Does it look unusual?",
        "I do not recognize the sign-in from my file. Was it normal?",
        "Take a look at these logins and tell me if anything seems off.",
        "Please have a look at my sign-ins for anything odd.",
        "Review all sign-ins from these records for unusual activity.",
        "Review the entire sign-in export for unusual activity.",
        "Review all sign-ins in the attached file for unusual activity.",
    ],
)
def test_clear_signin_goal_needs_no_reply(tmp_path, capsys, question):
    output = tmp_path / "answer"
    assert main(["ask", question, "--entra-export", str(FIXTURE), "--output", str(output), "--json"]) == 0
    brief = json.loads(capsys.readouterr().out)["answer"]
    assert "Disposition: Unresolved" in brief
    assert "1" * 64 in brief and "2" * 64 in brief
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
        if case["id"] == "A1":
            # The morning mentioned in both turns may cover only part of the export.
            assert code == 2 and response["status"] == "input_required"
            assert "only the intended records" in response["message"]
            assert not output.exists()
            code = main(start + ["--reply", "Review all sign-ins for unusual activity.", *flags])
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
        "Can you check my account activity before 2026-12-14T04:16:00Z?",
        "Can you review my account activity yesterday?",
        "Could you check my account activity after noon?",
        "Can you check the records before 04:16?",
    ],
)
def test_account_time_scope_survives_clarification(tmp_path, capsys, monkeypatch, query):
    """Naming sign-ins in the second turn cannot discard the original cutoff."""

    def unexpected_read(_path):
        pytest.fail("A generic reply tried to expand a time-limited review")

    monkeypatch.setattr("cops.workflows.soc_case.read_json", unexpected_read)
    flags = ["--json", "--entra-export", str(FIXTURE), "--output", str(tmp_path / "review")]
    assert main(["ask", query, "--reply", "Check these sign-ins for unusual activity.", *flags]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "input_required"
    assert "only the intended records" in result["message"]
    assert main(["ask", query, *flags]) == 2
    initial = json.loads(capsys.readouterr().out)
    assert initial["status"] == "clarification_required"
    assert "entire export" in initial["question"]
    assert not list(tmp_path.iterdir())


def test_account_time_scope_can_be_explicitly_expanded(tmp_path, capsys):
    """The operator can still choose the entire file after seeing the question."""
    flags = ["--json", "--entra-export", str(FIXTURE), "--output", str(tmp_path / "review")]
    query = "Can you check my account activity before 2026-12-14T04:16:00Z?"
    assert main(["ask", query, "--reply", "Review all sign-ins for unusual activity.", *flags]) == 0
    assert json.loads(capsys.readouterr().out)["answer"]
    assert (tmp_path / "review" / "case").is_dir()


def test_time_limited_reply_does_not_authorize_all_records(tmp_path, capsys):
    """The conflict fixture includes a record exactly at the excluded cutoff."""
    output = tmp_path / "review"
    args = [
        "ask",
        "Check only the first sign-in for unusual activity.",
        "--reply",
        "Review all sign-ins before 2026-12-14T04:16:00Z for unusual activity.",
        "--entra-export",
        str(FIXTURE),
        "--output",
        str(output),
        "--json",
    ]
    code = main(args)
    response = json.loads(capsys.readouterr().out)
    assert code == 2, response.get("answer")
    assert response["status"] == "input_required"
    assert "only the intended records" in response["message"]
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "request_text",
    [
        "Review all sign-ins before 04:16 for unusual activity.",
        "Check every sign-in after noon for unusual activity.",
        "Review all sign-ins between midnight and noon for unusual activity.",
        "Review all sign-ins from 04:15 to 04:16 for unusual activity.",
        "Were the sign-ins on 2026-12-14 unusual?",
        "Check the logins since yesterday for anything suspicious.",
        "Review all sign-ins during the last hour for unusual activity.",
        "Assess all sign-ins for unusual activity up to and including noon.",
        "Check all logins in the export for unusual activity. Exclude the newest one.",
        "Review all sign-ins from London for unusual activity.",
        "Review all sign-ins in London for unusual activity.",
        "Review all logins for unusual activity, restricted to mobile devices.",
        "Check sign-in #2 for anything unusual.",
        "Review all sign-ins in the attached file with a device name for unusual activity.",
        "Review all sign-ins in the attached file on Friday for unusual activity.",
        "Review all sign-ins in the supplied export at noon for unusual activity.",
        "Check every login with a device name for unusual activity.",
        "Review all sign-ins that failed for unusual activity.",
        "Review the second login for unusual activity.",
        "Check whether the single sign-in in the supplied file before noon was unusual.",
        "Check whether the single login in the export from London was odd.",
    ],
)
def test_scoped_requests_pause_before_reading_on_both_turns(tmp_path, capsys, monkeypatch, request_text):
    """A whole-file phrase or a single-record claim cannot override a selection."""

    def unexpected_read(_path):
        pytest.fail("A qualified assessment tried to read the export")

    monkeypatch.setattr("cops.workflows.soc_case.read_json", unexpected_read)
    flags = ["--json", "--entra-export", str(FIXTURE), "--output", str(tmp_path / "review")]
    for query in (None, "Check only the first sign-in for unusual activity.", "Can you help with this login?"):
        args = [request_text] if query is None else [query, "--reply", request_text]
        assert main(["ask", *args, *flags]) == 2
        response = capsys.readouterr()
        assert not response.err
        result = json.loads(response.out)
        if query is None:
            assert result["status"] == "clarification_required"
            assert result["question"].count("?") == 1 and "entire export" in result["question"]
        else:
            assert result["status"] == "input_required" and "question" not in result
        assert "only the intended records" in result["message"]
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


@pytest.mark.parametrize(
    "query",
    [
        "Can you check if the first or the last login looks normal? I don't know which one they meant.",
        "Is the sign-in we were talking about odd? I’m not sure if I meant this one or another.",
        "Should I check the one sign-in or every sign-in in the file for unusual activity? I'm not sure which.",
        "Does this login look odd? I could mean this one attempt or the account's pattern for the week.",
        "Can you check if the first or last sign-in looks odd?",
        "Is the login we were discussing unusual?",
        "I'm not sure which sign-in to look at. Are any of them abnormal?",
        "Should I check one sign-in or the entire export for unusual activity?",
        "Please check whether the single login in the supplied file is unusual.",
        "Can you check a single suspicious login from the file?",
        "Review one of these logins for unusual activity.",
        "Review one record from the sign-in export for unusual activity.",
    ],
)
def test_uncertain_scope_asks_once_then_accepts_explicit_export(tmp_path, capsys, query):
    output = tmp_path / "answer"
    args = ["ask", query, "--json", "--output", str(output), "--entra-export"]
    assert main([*args, "absent"]) == 2
    response = capsys.readouterr()
    assert not response.err
    first = json.loads(response.out)
    assert first["status"] == "clarification_required"
    assert first["question"].count("?") == 1 and "entire export" in first["question"]
    assert first["message"].count("?") == 1
    assert ' --reply "Check whether the single sign-in in the supplied file was unusual."' in first["message"]
    assert ' --reply "Review all sign-ins for unusual activity."' in first["message"]
    assert "absent" not in first["message"] and str(output) not in first["message"]
    assert main([*args, "absent", "--reply", "Check whether the sign-ins look unusual."]) == 2
    response = capsys.readouterr()
    assert not response.err
    assert json.loads(response.out)["status"] == "input_required"
    assert not list(tmp_path.iterdir())
    assert main([*args, str(FIXTURE), "--reply", "Review all sign-ins for unusual activity."]) == 0
    assert "Disposition: Unresolved" in json.loads(capsys.readouterr().out)["answer"]


@pytest.mark.parametrize(
    "reply",
    [
        "Check whether the single sign-in in the supplied file was unusual.",
        "Just check whether the one login already in the uploaded export looks suspicious.",
        "I mean this login from the attached file. Please review it for unusual activity.",
        "Use the sign-in in my report and check whether it looks odd.",
        "I mean the single sign-in in the report I uploaded. Assess whether it was normal.",
    ],
)
def test_explicit_single_local_signin_assessment(reply):
    assert requests_single_signin(reply)


@pytest.mark.parametrize(
    "reply",
    [
        "I have an unusual sign-in in the supplied file.",
        "The single login in the file looks odd.",
        "Please check the single login in the export.",
        "Was that one login unusual?",
        "Are the sign-ins in this file suspicious?",
        "Check whether the first sign-in in this file was unusual.",
        "Check this sign-in in the file or another one for unusual activity.",
        "Review the one login in the report and all sign-ins for unusual activity.",
        "Do not check whether the single sign-in in the supplied file was odd.",
        "Please count the unusual sign-ins in the supplied file.",
        "What does the suspicious login in the supplied file mean?",
        "Check the single sign-in in the export for unusual activity and contact the owner.",
        "Check the single login in the file for unusual activity and block the account.",
    ],
)
def test_single_signin_reply_requires_clear_local_scope_and_goal(reply):
    assert not requests_single_signin(reply)


@pytest.mark.parametrize(
    "query",
    [
        "I don't recognize the login. Don't check if it looks suspicious.",
        "I don't know which sign-in they meant. Do not open my file.",
        "I am not sure if I want you to review these unusual logins.",
        "I don't recognize this login. Please just count the unusual sign-ins.",
        "Can you follow up with the account owner about this sign-in?",
        "Does this sign-in need follow-up? Please block the account.",
        "Take a look at these unusual sign-ins and send a message to the user.",
    ],
)
def test_context_never_overrides_a_refusal_or_different_task(tmp_path, capsys, query):
    args = ["ask", query, "--json", "--entra-export", "absent", "--output", str(tmp_path / "unused")]
    for extra in [[], ["--reply", "Review all sign-ins for unusual activity."]]:
        assert main([*args, *extra]) == 2
        response = capsys.readouterr()
        assert not response.err
        result = json.loads(response.out)
        assert result["status"] == "input_required" and "--reply" not in result["message"]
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


@pytest.mark.parametrize(
    "prompt",
    [
        "Check this sign-in export for schema errors. Some records are suspicious.",
        "The sign-ins look unusual. Please verify the file format.",
        "Check this login export for missing fields, some entries seem odd.",
        "Review the sign-in export for duplicates because the data looks unusual.",
        "Check this sign-in in the file for schema errors. The event looks suspicious.",
    ],
)
@pytest.mark.parametrize("as_reply", [False, True])
def test_assessment_goal_belongs_to_request(tmp_path, capsys, monkeypatch, prompt, as_reply):
    """An observation cannot authorize a separate assessment on either turn."""

    def unexpected_read(_path):
        pytest.fail("An unrelated instruction opened the export")

    monkeypatch.setattr("cops.workflows.soc_case.read_json", unexpected_read)
    turn = ["Check my account.", "--reply", prompt] if as_reply else [prompt]
    flags = ["--json", "--entra-export", str(FIXTURE), "--output", str(tmp_path / "review")]
    assert main(["ask", *turn, *flags]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "input_required"
    assert "question" not in result and "--reply" not in result["message"]
    assert not requests_single_signin(prompt)
    assert not list(tmp_path.iterdir())
