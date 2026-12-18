"""Exercise natural sign-in questions without assuming that file access is authorized."""

import json
from pathlib import Path

import pytest

from cops.cli import main

FIXTURE = Path(__file__).parent / "fixtures/soc_case/redacted_entra_conflict.json"
LIMITED = "Were the logins for one location unusual?"
WHOLE = "Review every sign-in in the attachment for unusual activity."


def ask(directory, capsys, query, reply=None, *, written=False):
    output = directory / "answer"
    flags = ["--json", "--entra-export", str(FIXTURE), "--output", str(output)]
    if reply is not None:
        flags.extend(["--reply", reply])
    code = main(["ask", query, *flags])
    response = capsys.readouterr()
    assert not response.err
    result = json.loads(response.out)
    if written:
        assert code == 0 and result["status"] == "written"
        assert "Unresolved." in result["answer"]
        assert all(c * 64 in result["answer"] for c in "12")
        assert (output / "case").is_dir()
    else:
        assert code == 2 and not list(directory.iterdir())
        assert str(FIXTURE) not in response.out and query not in response.out
    return result


@pytest.fixture
def prevent_read(monkeypatch):
    def unexpected_read(path):
        pytest.fail("Unresolved intake opened the local sign-in file")

    monkeypatch.setattr("cops.workflows.soc_case.read_json", unexpected_read)


@pytest.mark.parametrize(
    "query",
    [
        "Walk through the login file. Does anything stand out?",
        "I'm covering the desk this morning. Do these sign-ins, taken together, seem ordinary?",
        "I'd like to know whether the attached login records raise any eyebrows.",
        "Read the export from start to finish and let me know if the logins seem strange.",
        "Does this login history look like business as usual?",
        "Can you tell me if the sign-ins are out-of-character?",
        "Check the sign-ins and tell me if they seem routine.",
        "Do these sign-ins seem ordinary or unusual?",
        "Check if the sign-ins seem normal or suspicious.",
        "Could you take a look through all of it and say whether anything odd stands out in the logins?",
        "Could you give the login export a once-over and say whether these sign-ins look legitimate?",
        "Can you flag anything that seems out of place in the whole sign-in log?",
        "Would you review the login activity in the supplied export for anything the next analyst should look at?",
        "Please scan through the whole sign-in export and tell me if anything seems unusual.",
        "Give this sign-in file a once-over for odd activity and point out any records that stand out.",
        "Do any of these authentication attempts look atypical?",
        "Can you tell me whether this account access activity looks legitimate?",
        "Could you check whether the logins in the attached file look odd when you have a moment?",
        "Before I file this, do any sign-ins need a closer look?",
        "I need a quick read on whether the logins look off. Use the full list.",
        "Are these logins, taken as a group, what we'd expect?",
        "Anything funny in these sign-in rows? Please take them together.",
        "Here are the sign-ins. Is there anything here we should follow up?",
        "Look through all recorded activity. Do any sign-ins look unusual?",
        "Go through these redacted sign-ins. Does anything look unusual?",
        "I want to know if any login in the exported list looks unusual. Please take all entries into account.",
        "Here's the sign-in export from the demo account. Could you review all of it and tell me if any activity looks unusual?",
        "I'm getting ready to shelve this sign-in export. Before I do, could you go through all the entries and call out any that seem unusual?",
        "Can you see whether anything looks out of place in the sign-in attachment without narrowing it to any single person or day?",
        "Can you give the full sign-in export a read and let me know if there were any logins that looked different from what you'd expect?",
        "Would you mind checking the sign-ins I attached for anything out of the ordinary, across all the entries that are there?",
        "Can you check the sign-ins and tell me where, if anywhere, you see unusual activity?",
        "Can you review yesterday's login export for anything unusual, using everything in the file even if it includes other days?",
        "Please check today's sign-in file for unusual activity using all records in the export even if it contains other dates.",
    ],
)
def test_clear_question_uses_supplied_file(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "The attached file contains the full batch. Could you check whether there are any signs of unusual activity?",
        "My export has all the rows. Does anything look odd?",
        "This file includes the entire set. Is there anything unexpected?",
        "The file has the complete batch. Can you see if there are signs of anything unusual?",
    ],
)
def test_complete_export_question_uses_supplied_context(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "The supplied file contains the full batch.",
        "Does anything look odd?",
        "The file contains the full batch. Can you check it?",
        "The file has the whole batch. Is there anything unusual about the totals?",
        "The invoice file contains the full batch. Is there anything unexpected?",
        "The spreadsheet has all the rows. Does anything look odd?",
        "My export has all the rows. Does anything look odd in the shipping log?",
        "The file contains the entire set of receipts. Is there anything unusual?",
        'The file contains the entire set. "Is there anything unusual?"',
        '"My export has all the rows." Does anything look odd?',
        "If approval arrives, the file has the whole batch. Does anything look odd?",
        "My export has all the rows. Does anything look odd? Only if approved.",
        "My export has all the rows. Does anything look odd? Actually, hold off.",
        "This file includes the entire set. Is there anything unexpected on Monday?",
    ],
)
def test_file_context_requires_direct_unqualified_assessment(tmp_path, capsys, prevent_read, query):
    ask(tmp_path, capsys, query)


def test_complete_file_description_cannot_resolve_a_scope_choice(tmp_path, capsys, prevent_read):
    ask(tmp_path, capsys, LIMITED, reply="My export has all the rows. Does anything look odd?")


@pytest.mark.parametrize(
    ("query", "topic"),
    [
        (LIMITED, "location"),
        ("Please review the browser sign-ins for unusual activity.", "browser sign-ins"),
        ("Do the remote logins look suspicious?", "remote sign-ins"),
        ("Check the events marked for follow-up for strange sign-ins.", "marked for follow-up"),
        ("Can you assess the sign-ins while the window is open between 11 and 12 for anything odd?", "time"),
        ("Review privileged logins for suspicious activity.", "account"),
        ("A teammate noticed an unfamiliar device. Check all sign-ins for unusual activity on that device.", "device"),
        ("Do any sign-ins seem odd? I can't decide between one device and all records.", "device"),
        ("Are these logins suspicious? I'm not clear whether to include successful attempts.", "successful"),
        ("Are these sign-ins odd? I don't know if that's meant to cover ones marked risky.", "risk"),
        ("Are the logins normal? I haven't decided whether to review entries before the alert.", "time"),
        ("Do the logins seem ordinary? The request does not say if we're counting failed ones.", "failed"),
        ("Is the earliest sign-in abnormal or should we look at all rows?", "sign-in"),
        ("Should I review the entire login file for unusual activity or just one record?", "sign-in"),
    ],
)
def test_scope_question_names_the_missing_choice(tmp_path, capsys, prevent_read, query, topic):
    result = ask(tmp_path, capsys, query)
    assert result["status"] == "clarification_required" and result["message"].count("?") == 1
    assert "entire export" in result["question"] and topic in result["question"]
    assert ask(tmp_path, capsys, query, "Assess these logins for unusual activity.")["status"] == "input_required"


@pytest.mark.parametrize(
    "reply",
    [
        WHOLE,
        "We should look at every sign-in in this log and flag anything strange.",
        "Treat the export as a single batch. Tell me if the logins seem ordinary.",
        "Go through all the login records and let me know if any look odd.",
        "I want an unusual activity check across the full attachment.",
        "Assess the entire file for unusual sign-ins. Include records from both sides of the alert.",
        "Base the review on the full file. Do any sign-ins stand out?",
        "Check them all, regardless of location, and tell me if any sign-ins look questionable.",
        "Please review the whole file. Include the evening entries and the rest of the export.",
        "Check all sign-ins, including the MFA challenges.",
        "Go through the entire export and include both sides of the alert.",
        "Across all entries in the attached file. Can you tell me whether the sign-ins look unusual?",
        "Review all sign-in outcomes in the attachment, including the failed ones, and see whether any logins seem unusual.",
        "Include the successful sign-ins and all other results. Judge the unusual activity using each record in the file.",
    ],
)
def test_explicit_confirmation_resolves_scope(tmp_path, capsys, reply):
    ask(tmp_path, capsys, LIMITED, reply, written=True)


@pytest.mark.parametrize(
    "reply",
    [
        "The entire export is available. Are these logins strange?",
        "I mentioned every login. Tell me if these sign-ins seem unusual.",
        "Should we check the whole login file for unusual activity?",
        "Maybe use the full file and tell me whether any logins seem unusual.",
        "Review all sign-ins for unusual activity if we have permission.",
        "Look at all sign-in outcomes in the export but include only failed results.",
        "Go through all records in the attachment for unusual sign-ins, once the account owner approves.",
        "Review every login for unusual activity or just use the latest device.",
        "Review all logins for unusual activity on a specific device.",
        "Look through all sign-ins from the attached file for unusual activity before noon.",
        "Check all logins for unusual activity. Focus on one location.",
        "Use the whole file as background. Check these sign-ins for unusual activity.",
        "Review the whole file for unusual expenses.",
        "Check every record for suspicious purchases.",
        "Assess the single sign-in in this file for unusual activity on one device.",
    ],
)
def test_unresolved_reply_cannot_authorize_a_broader_review(tmp_path, capsys, prevent_read, reply):
    result = ask(tmp_path, capsys, LIMITED, reply)
    assert result["status"] == "input_required" and "question" not in result


@pytest.mark.parametrize(
    "query",
    [
        "Review every login for unusual activity. Stop.",
        "Review all logins for unusual activity. I've changed my mind.",
        "Review all sign-ins for strange activity. Scratch that.",
        "Review all sign-ins for unusual activity. Actually, no.",
        "Check whether sign-ins look normal. No review for now.",
        "Go through all sign-ins and tell me if anything looks odd. No need to read the file.",
        "Pause the assessment. Do these sign-ins look ordinary?",
        "I decline the review. Are all sign-ins strange?",
        "Please cancel. Check the whole sign-in export for anything suspicious.",
        "Hold off on that. Assess all logins for unusual activity.",
        "Keep this review on hold. Look at all sign-ins for anything odd.",
        "I'm declining the assessment. Was the login activity unusual?",
        "I don't know which logins they meant. Don't open the file.",
    ],
)
def test_withdrawal_blocks_both_turns(tmp_path, capsys, prevent_read, query):
    for initial, reply in ((query, None), (query, WHOLE), (LIMITED, query)):
        result = ask(tmp_path, capsys, initial, reply)
        assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "request_text",
    [
        "Review all logins for unusual activity or just some of them.",
        "Review all logins for unusual activity if the team agrees.",
        "Review all logins for unusual activity when I give permission.",
        "Review all logins for unusual activity, subject to approval.",
        "Review the whole export and tell me if the logins seem routine, once approved.",
        "Review all sign-ins for anything unusual when we're ready.",
        "Review all logins for unusual activity or the last two.",
        "Review the entire file for unusual sign-ins, or check a subset.",
        "Assess every login. Is the attached file formatted in an unusual way?",
        "Check the single sign-in in this file for anything unusual if authorized.",
        "Check all sign-ins for unusual activity but leave out the last few.",
        "Check all sign-ins for unusual formatting.",
        "Use the whole file for context. Are these sign-ins odd?",
    ],
)
def test_unresolved_choice_blocks_both_turns(tmp_path, capsys, prevent_read, request_text):
    ask(tmp_path, capsys, request_text)
    assert ask(tmp_path, capsys, LIMITED, request_text)["status"] == "input_required"


@pytest.mark.parametrize(
    "query",
    [
        "Anything worth looking into in these exported logins?",
        "The last analyst saw an unfamiliar device. Do all the sign-ins in the attachment look normal?",
        "What's odd in the whole login export, if anything?",
        "Are any of the sign-ins worth a closer look when you compare accounts across the file?",
        "I can't tell if these sign-ins add up to anything strange. Can you review the lot?",
        "I cannot tell whether the logins are unusual. Can you review the lot?",
        "I can’t tell if these sign-ins look strange. Can you review the lot?",
    ],
)
def test_assessment_with_context_uses_full_export(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    ("context", "topic"),
    [
        ("There are on-site and remote entries. We haven't settled which group to review.", "group"),
        ("It includes employees and automated jobs. I'm unsure whether to include jobs.", "automated"),
        (
            "We exported activity from before and after the password reset. I'm undecided which period to include.",
            "password reset",
        ),
        ("The shift handoff flagged a few accounts. We haven't picked which accounts to include.", "account"),
        ("Some events prompted verification. We're still deciding whether to include those.", "verification"),
    ],
)
def test_unsettled_scope_blocks_export_before_open(tmp_path, capsys, prevent_read, context, topic):
    query = "Would you check whether the sign-ins look suspicious? " + context
    first = ask(tmp_path, capsys, query)
    assert first["status"] == "clarification_required" and first["question"].count("?") == 1
    assert topic in first["question"] and "entire export" in first["question"]
    assert ask(tmp_path, capsys, query, "I have the whole export.")["status"] == "input_required"


@pytest.mark.parametrize(
    "scope",
    [
        "The export covers more than one shift and the request form leaves the shift blank.",
        "Our review is for the evening shift.",
        "There is no shift selected on the work order.",
    ],
)
def test_shift_scope_leaves_export_unopened(tmp_path, capsys, prevent_read, scope):
    query = f"Can you check if the sign-ins were abnormal? {scope}"
    answer = ask(tmp_path, capsys, query)
    assert answer["status"] == "clarification_required"
    assert answer["question"].count("?") == 1
    assert "entire export" in answer["question"] and "shift" in answer["question"]
    assert ask(tmp_path, capsys, query, "Review the evening shift.")["status"] == "input_required"


@pytest.mark.parametrize(
    "note",
    (
        "The ticket says 'that one row' but doesn't identify it.",
        'The handoff mentions "the selected event" without giving a reference.',
        "The request calls for `a specific entry`.",
        "The note specifies “one record”.",
    ),
)
def test_quoted_scope_selector_leaves_export_unopened(tmp_path, capsys, prevent_read, note):
    query = f"We want to know if there's anything strange in this sign-in export. {note}"
    result = ask(tmp_path, capsys, query)
    assert result["status"] == "clarification_required" and result["question"].count("?") == 1
    assert "entire export" in result["question"] and "specific sign-in" in result["question"]
    assert ask(tmp_path, capsys, query, "The whole file is here.")["status"] == "input_required"


@pytest.mark.parametrize(
    "note",
    [
        'The ticket says "only yesterday".',
        "The note specifies ‘just the morning shift’.",
        "The owner wrote “wait for permission”.",
        "The instructions say `skip the contractors`.",
        'The request mentions "one record". The ticket says "do not proceed".',
        'The handoff says "only this week.',
    ],
)
@pytest.mark.parametrize("reply", [None, WHOLE])
def test_quoted_limit_requires_a_new_request(tmp_path, capsys, prevent_read, note, reply):
    """A quoted limit can withhold permission even when it never names the file."""
    query = f"Review all sign-ins for unusual activity. {note}"
    result = ask(tmp_path, capsys, query, reply)
    assert result["status"] == "input_required" and "--reply" not in result["message"]


def test_quoted_limit_in_assessment_reply_keeps_export_closed(tmp_path, capsys, prevent_read):
    query = "Can you help with my sign-in export?"
    reply = 'Review all sign-ins for unusual activity. The owner says "only yesterday".'
    result = ask(tmp_path, capsys, query, reply)
    assert result["status"] == "input_required"


@pytest.mark.parametrize(
    "query",
    [
        "I've attached the sign-in export. Could you help me with it?",
        "Here’s my login download. I could use some guidance on what to do with this.",
        "I have a file of sign-ins. Can you give us a hand?",
        "Here are the logins I exported. Please help me with these.",
        "This is the sign-in log. What should I look at?",
        "The login export is attached. Could you lend a hand?",
        "I shared the sign-in file. Would you help with that?",
        "These are our sign-ins. What should we do with them?",
        "I have a login report and could use some guidance.",
        "Can you help me make sense of this sign-in export?",
        "What can you tell me about these sign-ins?",
        "I could use a hand with the login list.",
        "I have a copy of my sign-in records. Where should I start?",
        "Could you sort this sign-in list out for me?",
        "Here's the sign-in export. Can you help?",
        "Can you walk me through this login export?",
    ],
)
def test_help_requires_signin_objective(tmp_path, capsys, monkeypatch, query):
    def unexpected_read(path):
        pytest.fail("A request for guidance cannot authorize a file read")

    with monkeypatch.context() as guard:
        guard.setattr("cops.workflows.soc_case.read_json", unexpected_read)
        first = ask(tmp_path, capsys, query)
        assert first["status"] == "clarification_required"
        assert first["question"].startswith("What should I check") and first["question"].count("?") == 1
        for vague in ("The whole file.", "Yes, please."):
            assert ask(tmp_path, capsys, query, vague)["status"] == "input_required"
    ask(tmp_path, capsys, query, WHOLE, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "I attached my sign-in report.",
        "Here are the sign-ins I exported.",
        "This login file is here to illustrate an example.",
        "I need help on a document. The login export is attached.",
        "I shared the sign-in file. Do not open it. Can you help?",
        "I have a login report. Could you help after approval?",
        "I have a login report. The note says 'can you help with it?'",
        "This is the sign-in log. I can help you with it.",
        "I need an email and a sign-in export. Could you give me a hand?",
        "I gave them the sign-in file. They asked for help with it.",
        "Here are our sign-ins. Could you give us a hand with the chart?",
        "I have a sign-in file. Can you help me with it when I say so?",
        "I can't share the sign-in file. Can you help?",
        "I have a login file. Can you help me with this other document?",
        "I have a copy of my sign-in records. I'm not asking you to review them.",
        "Here are the logins I exported. Could you help? Please wait.",
    ],
)
def test_help_does_not_override_context(tmp_path, capsys, prevent_read, query):
    for reply in (None, WHOLE):
        result = ask(tmp_path, capsys, query, reply)
        assert result["status"] == "input_required" and "--reply" not in result["message"]


def test_whole_file_review_directive_inherits_assessment(tmp_path, capsys):
    ask(tmp_path, capsys, LIMITED, "Yes, please review the full file.", written=True)


@pytest.mark.parametrize(
    "reply",
    [
        "Yes, include the administrators and all the other accounts.",
        "Yes, the complete export.",
        "Let's check the full file when the owner gives permission.",
        "Please review the full file, sticking to admin accounts.",
        "I want an assessment of the full file only for the on-site staff.",
        "Please review the whole export for unusual purchases.",
        "Review the whole export. Check for unusual expenses.",
        "Review the whole export and check for unusual account settings.",
        "Review the whole export. Perform the password reset.",
        "Review every record and include only recent verification prompts.",
        "Review every record and include only recent activity and the rest of the day.",
        "Review all sign-ins for unusual activity when I get back.",
        "Check the whole file. We'll decide which accounts are in scope later.",
    ],
)
def test_inherited_assessment_requires_unqualified_review_directive(tmp_path, capsys, prevent_read, reply):
    result = ask(tmp_path, capsys, LIMITED, reply)
    assert result["status"] == "input_required" and "question" not in result


@pytest.mark.parametrize(
    ("prompt", "topic", "reply"),
    [
        (
            "Should we focus on the overnight period or use the full export?",
            "overnight",
            "Let's use the full export, including the daytime sign-ins.",
        ),
        (
            "I haven't picked between the past two hours and the full span in the file.",
            "past two hours",
            "Go with the complete period in the file I provided.",
        ),
        (
            "We could focus on the day of the incident or use the full export.",
            "day of the incident",
            "Let's cover all dates in the file I sent.",
        ),
        (
            "I'm still deciding between the hours around the alert and all the records.",
            "around the alert",
            "Cover the entire time range in the supplied export.",
        ),
        (
            "The scope is open between one account and everybody in the supplied file.",
            "account",
            "Everyone in the supplied file is in scope.",
        ),
        (
            "I haven't picked between privileged accounts and the whole export.",
            "privileged accounts",
            "Include every account from the supplied export.",
        ),
        (
            "The choice is remote sign-ins or the whole export.",
            "remote sign-ins",
            "Every sign-in in the file I provided, regardless of location.",
        ),
        (
            "I don't know if we should use browser sign-ins or every kind of sign-in.",
            "browser sign-ins",
            "All sign-in kinds are in scope. Use the entire export.",
        ),
        (
            "I'm not sure whether to check only the events flagged for follow-up.",
            "marked for follow-up",
            "Assess the entire export, including records that weren't flagged.",
        ),
        (
            "I haven't decided if that means only failed logins or successful ones too.",
            "failed sign-ins",
            "Use the supplied export in full. Include successes and failures.",
        ),
    ],
)
def test_scope_selection_carries_forward_assessment(tmp_path, capsys, monkeypatch, prompt, topic, reply):
    query = "Could you assess whether the sign-ins look unusual? " + prompt

    def unexpected_read(path):
        pytest.fail("Unresolved intake opened the local sign-in file")

    with monkeypatch.context() as guards:
        guards.setattr("cops.workflows.soc_case.read_json", unexpected_read)
        first = ask(tmp_path, capsys, query)
    assert first["status"] == "clarification_required"
    assert first["message"].count("?") == 1 and "entire export" in first["question"] and topic in first["question"]
    if topic == "failed sign-ins":
        assert "successful" not in first["question"]
    ask(tmp_path, capsys, query, reply, written=True)


@pytest.mark.parametrize(
    ("query", "reply"),
    [
        (LIMITED, "Yes, all of it."),
        (LIMITED, "Go with the full period in the file I sent."),
        (LIMITED, "Include every account in the supplied export."),
        (LIMITED, "Every login in the export I shared when we have approval."),
        (LIMITED, "Everybody in the original export is in scope. Draft a note."),
        (LIMITED, "The entire export is available for review."),
        (LIMITED, "Use the original file in full, apart from the failed sign-ins."),
        (LIMITED, "Review the full export, including entries that weren't flagged. Wait."),
        (LIMITED, "Review the whole sign-in export, including only entries that weren't flagged."),
        (LIMITED, "All kinds are in scope. Use the whole file as background."),
        (LIMITED, "Use the whole file if the export is approved."),
        (
            "Can you check these sign-ins for unusual activity around the alert, subject to approval?",
            "Cover all dates in the supplied export.",
        ),
        ("Review the sign-ins for unusual activity when we can use the records.", "Use the full export."),
        ("Are admin sign-ins before noon unusual?", "Include every account in the supplied export."),
        (
            "I haven't decided whether the login file should include a specific time range.",
            "Use the full period in the file I sent.",
        ),
        ("Is the login file schema unusual? Check only the latest entry.", "Go with the entire export."),
        (
            "Can you scan through yesterday's sign-ins to see anything suspicious?",
            "Every sign-in from the file I sent after the alert.",
        ),
        (
            "Review every login for anything odd and point me to entries that failed yesterday.",
            "Every login in the export I shared, only before the alert.",
        ),
    ],
)
def test_scope_selection_does_not_resolve_a_remaining_limit(tmp_path, capsys, prevent_read, query, reply):
    ask(tmp_path, capsys, query)
    assert ask(tmp_path, capsys, query, reply)["status"] == "input_required"


@pytest.mark.parametrize(
    "query",
    [
        "Let's drop the unusual sign-in assessment and leave the file alone.",
        "For training, suppose I asked whether the sign-ins looked suspicious. Could we discuss that?",
        "Can you stand down on this sign-in review? Leave the export untouched.",
        "Can you check whether the sign-ins look odd and reset the account password?",
        "I haven't decided whether I want you to review the logins for anything unusual.",
    ],
)
def test_withheld_or_competing_requests_cannot_be_resumed(tmp_path, capsys, prevent_read, query):
    for reply in (None, WHOLE):
        result = ask(tmp_path, capsys, query, reply)
        assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "query",
    [
        "Looking across the sign-in export, what jumps out as potentially dodgy?",
        "Take a pass over these logins and see whether any stick out.",
        "Anything about the attached sign-in history that should give us pause?",
        "Would any of the login events in the export make you take a second look?",
        "I want to know if something doesn't fit in the login activity I sent.",
    ],
)
def test_assessment_goal_is_composed_from_request_and_evidence(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    ("unresolved", "topic", "reply"),
    [
        (
            "I haven't worked out whether service identities belong in it.",
            "service identit",
            "Use the attachment, in its entirety, for the assessment.",
        ),
        (
            "The edge of the time window is still up in the air.",
            "time",
            "Let's go through the complete sign-in history in the file.",
        ),
        (
            "I'm torn on whether it should cover managed laptops.",
            "managed",
            "Run the check across everything in that export.",
        ),
        (
            "We're weighing accounts in the help desk against the whole file.",
            "account",
            "For the scope, go with all of the events in the file I supplied.",
        ),
    ],
)
def test_goal_scope_and_answer_are_independent(tmp_path, capsys, monkeypatch, unresolved, topic, reply):
    query = f"Could you flag anything unusual in these logins? {unresolved}"
    with monkeypatch.context() as guards:

        def unexpected_read(path):
            pytest.fail("Unresolved intake opened the local sign-in file")

        guards.setattr("cops.workflows.soc_case.read_json", unexpected_read)
        first = ask(tmp_path, capsys, query)
    assert first["status"] == "clarification_required"
    assert topic in first["question"] and "entire export" in first["question"]
    ask(tmp_path, capsys, query, reply, written=True)


@pytest.mark.parametrize(
    "query",
    [
        'My colleague wrote "could you review the complete login export for anything unusual?"',
        '"Review the full sign-in history for odd events." That is an example request.',
        "Would any of the login events in the export make you take a second look? I'm not authorizing a review.",
        "Take a pass over these logins and flag unusual billing.",
        "Review all the login events involving managed laptops for anything strange.",
        "Assess the full sign-in file for unusual activity of one account.",
        "Review all logins for the payroll app for anomalies.",
        "I attached the sign-ins. Does the invoice look odd?",
    ],
)
def test_composed_intake_still_blocks_quoted_unrelated_or_limited_requests(tmp_path, capsys, prevent_read, query):
    ask(tmp_path, capsys, query)


@pytest.mark.parametrize(
    "reply",
    [
        "Run the check across everything in that export once the owner confirms.",
        "Let's go through the complete sign-in history involving managed laptops.",
        "Go with all of the events whose device ID we recognize.",
        "Review all of the evidence in the attachment for unusual billing.",
        'My colleague wrote "use the whole file for the assessment."',
        "The assessment should include the help desk accounts and those in engineering.",
        "Could you check whether the whole export is available?",
    ],
)
def test_composed_reply_requires_clear_complete_selection(tmp_path, capsys, prevent_read, reply):
    assert ask(tmp_path, capsys, LIMITED, reply)["status"] == "input_required"


@pytest.mark.parametrize(
    ("query", "reply"),
    [
        (
            "I haven't decided whether I want you to review the whole export. Are these logins odd?",
            "Review every record in the file for unusual activity.",
        ),
        ("Can you assess these sign-ins for odd staff purchases?", None),
        (
            "Could you flag anything unusual in these sign-ins? Just look at the first event.",
            "Go to the end of the export.",
        ),
        (
            "Do these logins look odd? I'm deciding between that group and the whole file.",
            "Review the entire file. Do not limit it to work hours but do not open it.",
        ),
        (
            "Which part of this travel report should we use after lunch?",
            "Review every sign-in in the file for unusual activity.",
        ),
    ],
)
def test_scope_clarification_inherits_only_authorized_intent(tmp_path, capsys, prevent_read, query, reply):
    assert ask(tmp_path, capsys, query, reply=reply)["status"] == "input_required"


@pytest.mark.parametrize(
    ("context", "choices", "reply"),
    [
        (
            "The file includes failed attempts and successful attempts. We haven't picked which results to assess.",
            "only successful sign-ins or only failed sign-ins?",
            "Review the whole export, failures and successes.",
        ),
        (
            "There were successes and failures. I haven't chosen which outcome to look at.",
            "only successful sign-ins or only failed sign-ins?",
            "Assess the entire export, including successes and failures.",
        ),
        (
            "There are shared workstation logins. We're unsure whether to include them.",
            "or exclude sign-ins from shared devices such as kiosks?",
            "Use the entire supplied export.",
        ),
        (
            "Several people used kiosks. We're still deciding whether those are in scope.",
            "or exclude sign-ins from shared devices such as kiosks?",
            "Use the whole file.",
        ),
        (
            "I'm unsure whether to include only kiosk sign-ins.",
            "or only sign-ins from shared devices such as kiosks?",
            "Use the entire supplied export.",
        ),
        (
            "I can't decide between just the kiosk activity or the whole export.",
            "or only sign-ins from shared devices such as kiosks?",
            "Use the entire supplied export.",
        ),
        (
            "The request from our team mentions administrative accounts. I'm unsure whether to include the remaining accounts.",
            "or only sign-ins for administrative accounts?",
            "Include the administrative accounts and all other accounts in this export.",
        ),
        (
            "I'm unsure whether to include everyone else as well as privileged accounts.",
            "or only sign-ins for privileged accounts?",
            "Cover everyone else and the privileged accounts in the supplied export.",
        ),
    ],
)
def test_scope_question_distinguishes_named_inclusion_and_subset(
    tmp_path, capsys, monkeypatch, context, choices, reply
):
    query = "Could you assess whether these sign-ins look unusual? " + context

    def unexpected_read(path):
        pytest.fail("Unresolved intake opened the local sign-in file")

    with monkeypatch.context() as guards:
        guards.setattr("cops.workflows.soc_case.read_json", unexpected_read)
        first = ask(tmp_path, capsys, query)
    assert first["status"] == "clarification_required"
    assert first["question"].endswith(choices) and first["question"].count("?") == 1
    ask(tmp_path, capsys, query, reply, written=True)


@pytest.mark.parametrize(
    ("context", "reply"),
    [
        ("I'm unsure whether to include the kiosk sign-ins.", "Exclude kiosk sign-ins."),
        ("I'm unsure whether to include the kiosk sign-ins.", "Yes, include those."),
        ("I haven't picked between failed and successful logins.", "Check failed attempts only."),
        ("I'm unsure whether to include people besides admin accounts.", "Include admin accounts."),
        ("I'm unsure whether to include people besides admin accounts.", "Include admin accounts and everyone else."),
        (
            "I'm unsure whether to include people besides admin accounts.",
            "Include admin accounts and other accounts in the export.",
        ),
        (
            "I'm unsure whether to include people besides admin accounts. I'm still deciding what cutoffs to use.",
            "Include admin accounts and everyone else in the export.",
        ),
        (
            "I'm unsure whether to include people besides admin accounts.",
            "Include privileged accounts and everyone else in the export.",
        ),
        (
            "I'm unsure whether to include people besides admin accounts.",
            "Include admin accounts and everyone else in the export before noon.",
        ),
        (
            "I'm unsure whether to include people besides admin accounts. I haven't settled on a location.",
            "Include admin accounts and everyone else in the export.",
        ),
        (
            "I'm unsure whether to include people besides admin accounts. I haven't picked which days.",
            "Include admin accounts and everyone else in the export.",
        ),
        (
            "The team asked about administrative accounts. I'm undecided what kind of application to check.",
            "Include the administrative accounts and everyone else in the export.",
        ),
        (
            "I'm unsure whether to include people besides admin accounts.",
            "Include admin accounts and everyone else in the export. Actually, wait.",
        ),
        (
            "I'm unsure whether to include people besides admin accounts.",
            '"Include admin accounts and everyone else in the export."',
        ),
    ],
)
def test_subset_and_other_limits_do_not_become_whole_file_permission(tmp_path, capsys, prevent_read, context, reply):
    query = "Could you assess whether these sign-ins look unusual? " + context
    assert ask(tmp_path, capsys, query)["status"] == "clarification_required"
    assert ask(tmp_path, capsys, query, reply)["status"] == "input_required"


def test_unspecified_record_keeps_export_unopened(tmp_path, capsys, monkeypatch):
    query = "Does the login look wrong? The note points to a row but doesn't say which."
    with monkeypatch.context() as scoped:

        def cannot_open(path):
            pytest.fail("An unspecified record cannot authorize reading the export")

        scoped.setattr("cops.workflows.soc_case.read_json", cannot_open)
        answer = ask(tmp_path, capsys, query)
        assert "specific sign-in" in answer["question"]
        assert ask(tmp_path, capsys, query, "Review that row.")["status"] == "input_required"
    ask(tmp_path, capsys, query, "Check every record in the supplied file.", written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Can you make a determination from the login file? I haven't told you what the determination needs to cover.",
        "Do these sign-ins look unusual? I haven't told you what the assessment needs to cover.",
    ],
)
def test_missing_objective_needs_one_question(tmp_path, capsys, monkeypatch, query):
    with monkeypatch.context() as patch:
        patch.setattr(
            "cops.workflows.soc_case.read_json", lambda path: pytest.fail("Opened export without an objective")
        )
        first = ask(tmp_path, capsys, query)
        assert first["status"] == "clarification_required"
        assert first["question"].count("?") == 1 and first["question"].startswith("What should I check")
        assert ask(tmp_path, capsys, query, "Use the entire sign-in file.")["status"] == "input_required"
    ask(
        tmp_path,
        capsys,
        query,
        "Check whether the sign-ins look unusual. The scope is every record in the file.",
        written=True,
    )


@pytest.mark.parametrize(
    ("query", "topic"),
    [
        (
            "Do these logins look suspicious? I'm split between all entries and only those after 3 pm.",
            "a specific time range",
        ),
        (
            "Do these logins look suspicious? Should we check successes as well as failures, or only failures?",
            "or only failed sign-ins",
        ),
        (
            "Do these logins look suspicious? I was told to start at a marker, but the note doesn't say where it is.",
            "event marker",
        ),
        (
            "Can you make a determination from the sign-in list? I haven't told you what the determination needs to cover.",
            "What should I check",
        ),
        (
            "Do the sign-ins look suspicious? The team hasn't decided whether we include contractors.",
            "exclude sign-ins for contractors",
        ),
        (
            "Do these sign-ins look unusual? I don't know whether the service accounts belong in the review.",
            "exclude sign-ins for service identities",
        ),
        (
            "Check for suspicious logins. One person said to use the full file and another said to leave out accounts from one team.",
            "exclude sign-ins for a particular group",
        ),
    ],
)
def test_clarification_addresses_the_unresolved_dimension(tmp_path, capsys, prevent_read, query, topic):
    result = ask(tmp_path, capsys, query)
    assert result["status"] == "clarification_required" and result["message"].count("?") == 1
    assert topic in result["question"]


@pytest.mark.parametrize(
    "choice",
    [
        "I'm unsure about counting the successful logins as well as the unsuccessful ones.",
        "I'm unsure about counting failed logins in addition to successful ones.",
        "I requested an export around one login. Should we assess just that entry or all the records?",
        "We need to pick whether to check the entries we marked earlier or all of them.",
        "I'm split between everyone in the file and only the people on my team.",
    ],
)
def test_scope_question_does_not_guess_a_restriction(tmp_path, capsys, prevent_read, choice):
    query = f"Can you review this export for unusual sign-ins? {choice}"
    result = ask(tmp_path, capsys, query)
    assert result["status"] == "clarification_required"
    assert result["question"] == (
        "Should I assess the entire export for unusual sign-ins, or only a specific sign-in or group of records?"
    )
    code = main(["ask", query, "--entra-export", str(FIXTURE), "--output", str(tmp_path / "answer")])
    assert code == 2 and not list(tmp_path.iterdir())
    assert capsys.readouterr().out.strip() == result["message"]


@pytest.mark.parametrize(
    ("query", "topic", "reply"),
    [
        (
            "Check for odd logins from the earlier shift. We don't remember which shift we picked.",
            "shift",
            "We want both and any other sign-ins in there. Look through the entire file.",
        ),
        (
            "Do these sign-ins on a particular device look strange?",
            "device",
            "Let's drop the device restriction and check all sign-ins in the file.",
        ),
        (
            "Can you take a look at the logins right after the handoff? I'm unsure which handoff.",
            "time range",
            "Please take the whole file. There's no handoff cutoff for this review.",
        ),
        (
            "Could you review the sign-ins for that person? I can't recall who it was.",
            "particular account",
            "Everybody in the list. Use the full export.",
        ),
        (
            'Please check for weird sign-ins. The request calls for "one row".',
            "specific sign-in",
            "Ignore the one-row note. Review all sign-in rows in the file.",
        ),
        (
            "Did any logins after lunch stand out?",
            "time range",
            "Just review the whole file, from the first sign-in to the last.",
        ),
        (
            "For the sign-in review, should it be the declined entries or everything? Can you check?",
            "declined",
            "Check every entry in the export, including the sign-ins that went through.",
        ),
        (
            "Quick check on the sign-ins by location, please. We still need to choose a site.",
            "specific location",
            "All locations. Please cover every sign-in in the export.",
        ),
        (
            "Do the sign-ins look unusual for one of these accounts? I haven't chosen the account.",
            "particular account",
            "Let's do all accounts and look at every login in the file.",
        ),
        (
            "Look at the sign-ins marked for follow-up, unless the entire file is what we should be reviewing.",
            "marked for follow-up",
            "The whole export, please. Include the ones with no follow-up mark as well.",
        ),
        (
            "Can you look for unusual sign-ins on the shared computer? We haven't chosen which computers.",
            "shared devices",
            "Include all the computers and all the sign-ins in the file.",
        ),
        (
            "Check the logins from the sites we spoke about. I don't remember if that meant one office or all offices.",
            "specific location",
            "Cover the whole export, regardless of which place is listed.",
        ),
    ],
)
def test_context_can_accompany_an_explicit_whole_file_reply(tmp_path, capsys, monkeypatch, query, topic, reply):
    def unexpected_read(path):
        pytest.fail("The initial question left scope unresolved")

    with monkeypatch.context() as guards:
        guards.setattr("cops.workflows.soc_case.read_json", unexpected_read)
        first = ask(tmp_path, capsys, query)
        assert first["status"] == "clarification_required"
        assert first["question"].count("?") == 1 and topic in first["question"]
    ask(tmp_path, capsys, query, reply, written=True)


@pytest.mark.parametrize(
    "reply",
    [
        "Use most of the later ones. Leave out the ones we discussed.",
        "Probably one of the loaners. I'm waiting for the label.",
        "The one the second reviewer mentioned. I don't know its row number.",
        "Around the first one, though I don't know when that was.",
        "The place we don't usually work from, if that helps.",
        "It's the alias the analyst uses at work, probably.",
        "All locations.",
        "Yes, the full export is available.",
        "Ignore the one-row note.",
        "The whole export, please. Actually, wait.",
        "Just review the whole file, excluding last week.",
        "Review the whole file once the reviewer grants approval.",
        "Check the complete export, please, but exclude the shared devices.",
    ],
)
def test_partial_scope_context_cannot_authorize_evidence_access(tmp_path, capsys, prevent_read, reply):
    first = ask(tmp_path, capsys, LIMITED)
    assert first["status"] == "clarification_required"
    assert ask(tmp_path, capsys, LIMITED, reply)["status"] == "input_required"


@pytest.mark.parametrize(
    "query",
    [
        "Please read through the entire sign-in export I shared and tell me which records look odd.",
        "Can you check every login I provided and point out any that seem suspicious?",
        "Check all the logins in this copy for unexpected activity.",
        "Please review the whole download for sign-ins that stand out.",
        "I need the full login export reviewed for suspicious activity.",
        "We'd like this entire file checked for unusual logins.",
        "I would like the whole sign-in file assessed for anything strange, please.",
        "Mind checking every login in the file for anything unusual?",
        "Would you mind reviewing all the sign-ins in this download for anything odd?",
        "Could you go through the whole sign-in list and tell me which entries look unexpected?",
        "Please check all the attached sign-ins from the first one to the last for anything odd.",
        "Go over the attached login records from first to last. Does anything look suspicious?",
        "Review every sign-in in the export and pick out any that look unusual.",
        "Please check the complete file and tell me which logins seem odd.",
        "Could you go through the complete sign-in export and tell me which events seem strange?",
        "Go over every login I sent and flag any that look suspicious.",
    ],
)
def test_complete_signin_assessment(tmp_path, capsys, query):
    """An explicit full-file review with a verdict request is sufficient."""
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Only review the first sign-in in this download for suspicious activity.",
        "Please read through the entire sign-in export I shared and tell me which records look odd, after I approve.",
        "Can you check every login I provided and point out any that seem suspicious? Hold off for now.",
        "Check all the logins in this copy from one department for unexpected activity.",
        "Check all the logins in this copy only from this morning for unexpected activity.",
        "Please review the whole download for sign-ins that stand out, but only for one location.",
        "I need the full login export reviewed for suspicious activity once permission is granted.",
        "We'd like this entire file checked for unusual logins. Don't open it.",
        "I would like the whole sign-in file assessed for anything strange, except successful logins.",
        "Mind checking every login in the file for anything unusual if I give permission?",
        "Would you mind reviewing all the sign-ins in this download for anything odd, just for one account?",
        "Could you go through the whole sign-in list and tell me which entries look unexpected? Do not start yet.",
        "Please check all the attached sign-ins from the first one to the last for anything odd, excluding failures.",
        "Go over the attached login records from first to last for just one region. Does anything look suspicious?",
        "Review every sign-in in the export and pick out any that look unusual in the last hour.",
        "Please check the complete file and tell me which logins seem odd. Only include failures.",
        "Could you go through the complete sign-in export and tell me which events seem strange? Wait for approval.",
        "Go over every login I sent and flag any that look suspicious for one account.",
        'An example request is "Check all the sign-ins in this download for anything unusual."',
        "The operator wanted the whole sign-in file checked for strange activity.",
        "Can you check every login I provided and point out any that seem suspicious for a single team?",
        "Go over every login I sent and flag any that look suspicious for just one region.",
        "Please review the whole download for just one region for sign-ins that stand out.",
        "Check every login for just one department and flag any that look suspicious.",
        "Please review the whole login export for one group for anything odd.",
        "How would I go over every login I sent and flag any that look suspicious?",
        "I was asked to go over every login I sent and flag any that look suspicious.",
        "Tell me how to check the entire login file for suspicious activity.",
    ],
)
def test_complete_signin_limits(tmp_path, capsys, prevent_read, query):
    """A file description cannot erase a limit or grant permission on its own."""
    assert ask(tmp_path, capsys, query)["status"] in {"input_required", "clarification_required"}


@pytest.mark.parametrize(
    "reply",
    [
        "All of them, please. Check every login in this export for anything odd.",
        "Let's cover every location. Please review all the attached sign-ins for unusual activity.",
        "Everyone, please. Look through the whole sign-in file now for unusual activity.",
        "Include the rest as well. Check the full file and point out any unusual sign-ins.",
        "Please use every row in the file and look for unusual logins.",
        "Use the whole export now and flag any suspicious sign-ins.",
        "Check all the sign-ins in this file for strange activity at any time.",
        "Include all outcomes and go over the entire attachment for suspicious sign-ins.",
        "Cover every date and time in the file. Review every login for anything unexpected.",
        "Let's include every entry instead. Please check the complete file for odd logins.",
    ],
)
def test_inclusive_detail_with_full_review(tmp_path, capsys, monkeypatch, reply):
    """Only the answer selecting the full export can start a case."""
    with monkeypatch.context() as guards:
        guards.setattr("cops.workflows.soc_case.read_json", lambda _: pytest.fail("Opened before scope was clear"))
        first = ask(tmp_path, capsys, LIMITED)
    assert first["status"] == "clarification_required"
    assert first["question"].count("?") == 1 and "location" in first["question"]
    ask(tmp_path, capsys, LIMITED, reply, written=True)


@pytest.mark.parametrize(
    "reply",
    [
        "All of them, please.",
        "Include the rest as well.",
        "Everyone, please. Look for strange sign-ins.",
        "Let's cover every location. Check for anything strange.",
        "Include all outcomes and go over the last part of the file for suspicious sign-ins.",
        "Use the whole file now and look for unusual sign-ins in the other office.",
        "Use all the attached sign-ins from this morning and flag any suspicious sign-ins.",
        "Every location? Review the whole sign-in file now for unusual activity.",
        "Use every row in the file and look for unusual logins once I approve.",
        "Everyone, please. Use the whole file and point out unusual sign-ins. Actually, wait.",
        "Include the rest as well, except one account. Check the full export for unusual logins.",
        "Include all outcomes. Review every login for anything odd and count the rows.",
        "All of them. Don't check the entire file now.",
        'All of them. "Use every row in the file and look for unusual sign-ins."',
    ],
)
def test_inclusive_detail_keeps_limits(tmp_path, capsys, prevent_read, reply):
    """An aside, an unanswered question or a veto cannot grant whole-file access."""
    assert ask(tmp_path, capsys, LIMITED, reply)["status"] == "input_required"


@pytest.mark.parametrize(
    ("query", "topic", "reply"),
    [
        (
            "Can you review the sign-ins from the part we set aside? I don't have the cut line.",
            "sign-in or group of records",
            "Use most of the later ones. Leave out the ones we discussed.",
        ),
        (
            "Can you check the logins for one of two aliases? I don't know which alias.",
            "particular account",
            "The one the reviewer mentioned. I don't know its row number.",
        ),
        (
            "Does anything look off with the sign-ins just before the break?",
            "time range",
            "Around the first one, though I don't know when that was.",
        ),
        (
            "Can you check the logins from the other location?",
            "specific location",
            "The place we don't typically work from, if that helps.",
        ),
        (
            "Can you assess whether any sign-ins look suspicious? I'm still deciding between a single account and all accounts in this export.",
            "account",
            "I'm still deciding. Just the most useful bit for now, please.",
        ),
        (LIMITED, "location", "We're still deciding."),
    ],
)
def test_unsettled_scope_has_a_safe_next_input(tmp_path, capsys, prevent_read, query, topic, reply):
    first = ask(tmp_path, capsys, query)
    assert first["status"] == "clarification_required" and topic in first["question"]
    response = ask(tmp_path, capsys, query, reply)
    assert response["status"] == "input_required"
    assert "file containing only the intended records" in response["message"]
    assert 'Add --reply "Review all sign-ins for unusual activity."' in response["message"]


@pytest.mark.parametrize(
    "query",
    [
        "Look through all recorded activity after the outage. Do any sign-ins look unusual?",
        "Go through these redacted sign-ins from one device. Does anything look unusual?",
        "I want to know if any login in the exported list for one account looks unusual.",
        "Here's the sign-in export from the demo account. Review all of it for unusual activity after the meeting.",
        "Before I authorize it, could you go through all the login entries and call out any that seem unusual?",
        "Do any sign-ins look unusual without narrowing it to any single person or day, but only among the failed logins?",
        "Are there any logins that looked different from what you'd expect during the last shift?",
        "Check all the sign-ins that are there after the meeting for anything unusual.",
        "Check the sign-ins and tell me where, if any login came from London, you see unusual activity.",
        "Can you check yesterday's login export for unusual logins, using everything in the file if my manager approves?",
        "Could you review yesterday's sign-ins for anything unusual, using everything in the file even if it includes other days?",
        "Review today's sign-in export for unusual activity after noon using all records in the export even if it contains other dates.",
        "Review yesterday's login export for anything odd, using everything in the file even if it includes other days, but only for one user.",
        "We might get approval. Before I do, can you look through all login records for anything unusual?",
        "Review only yesterday's login export for suspicious logins using everything in the file even if it includes other days.",
    ],
)
def test_whole_file_references_preserve_separate_limits(tmp_path, capsys, prevent_read, query):
    ask(tmp_path, capsys, query)


@pytest.mark.parametrize(
    "decision",
    [
        "Wait.",
        "Please don't open the file.",
        "No.",
        "We're not allowed to proceed.",
        "Just the most useful bit for now, please. Never mind.",
        "Just the most useful bit for now, please, if authorized.",
        "I mean the choice of whether to proceed.",
    ],
)
def test_undecided_reply_cannot_disguise_a_hold(tmp_path, capsys, prevent_read, decision):
    response = ask(tmp_path, capsys, LIMITED, f"I'm still deciding. {decision}")
    assert response["status"] == "input_required" and "--reply" not in response["message"]


def test_explicitly_withdrawn_scope_review_does_not_offer_a_retry(tmp_path, capsys, prevent_read):
    initial = "I thought we needed a login assessment, but that's off the list. Nothing to do here."
    response = ask(tmp_path, capsys, initial)
    assert response["status"] == "input_required" and "--reply" not in response["message"]
    response = ask(tmp_path, capsys, LIMITED, "The whole export, please. Nothing to do here.")
    assert response["status"] == "input_required" and "--reply" not in response["message"]


@pytest.mark.parametrize(
    "query",
    [
        "Review these sign-ins from the later shift, but I don't remember if we're allowed to access the whole file.",
        "Review these sign-ins from the later shift if the owner gives permission.",
        "Can you review the sign-ins from one device? We should stop this review.",
        "Can you review the sign-ins from one device? I only want an explanation of the file format.",
        "Review these sign-ins for unusual activity. I'm just not sure yet whether we want to proceed.",
        "Review these logins for anything unusual. We haven't chosen whether to use the file or leave it closed.",
        "Assess the sign-ins for anything odd. Should the review use all the records or wait for permission? I haven't picked one yet.",
        "Check for unusual sign-ins once we set the scope and the owner approves.",
        "Check for unusual sign-ins once we set the scope. Wait for me.",
        "Review the logins for anything odd after I tell you whether the file is approved.",
        "Check for odd sign-ins once I've picked the scope. This is only an example.",
        "Check for odd sign-ins once I've picked the scope. I haven't agreed to the review yet.",
    ],
)
def test_a_full_scope_reply_cannot_override_a_hold_or_competing_goal(tmp_path, capsys, prevent_read, query):
    ask(tmp_path, capsys, query)
    assert ask(tmp_path, capsys, query, "Review the entire export.")["status"] == "input_required"


PENDING_SELECTION = (
    ("Do these logins seem odd? The note suggests just the flagged entries. We received a full batch.", "flagged"),
    ("Do these logins seem unusual? We were not told which entry to check.", "specific sign-in"),
    ("Does this sign-in look unusual? I wasn't told which row was meant.", "specific sign-in"),
)


@pytest.mark.parametrize(("query", "topic"), PENDING_SELECTION)
def test_pending_selection_keeps_file_closed(tmp_path, capsys, prevent_read, query, topic):
    response = ask(tmp_path, capsys, query)
    assert response["status"] == "clarification_required"
    assert "entire export" in response["question"] and topic in response["question"]
    assert response["question"].count("?") == 1
    for reply in (
        "Review these logins for unusual activity.",
        "Use all rows in this file for the assessment, except the last one.",
        "Don't review the file.",
    ):
        ask(tmp_path, capsys, query, reply)


@pytest.mark.parametrize(("query", "topic"), PENDING_SELECTION)
@pytest.mark.parametrize(
    "reply",
    ["Review all sign-in records in this file, please.", "Use every row in the attached file for the assessment."],
)
def test_whole_file_answer_settles_selection(tmp_path, capsys, query, topic, reply):
    ask(tmp_path, capsys, query, reply, written=True)


@pytest.mark.parametrize(
    ("query", "reply"),
    [
        (
            "Please review the login they meant. We have no timestamp for the record.",
            "Widen the scope to every login in this file.",
        ),
        (
            "Can you check the later sign-ins? Our note gives no end time.",
            "Review the entire file for unusual activity.",
        ),
        (
            "Can you check whether one sign-in was unusual? We don't have the record handy.",
            "Switch it to an assessment of all logins in this export.",
        ),
        (
            "Are these afternoon logins out of the ordinary?",
            "Review the file end to end, including the afternoon and everything else in it.",
        ),
        (LIMITED, "Cover the entire export and review all sign-ins in it."),
        (LIMITED, "Include all devices represented in this export. Check all the sign-ins."),
        (LIMITED, "Use this file in full, including the records we did not discuss."),
        (LIMITED, "Include the later part too. Assess every login in this export."),
        (
            "I need a read on the logins before and after handover. We haven't picked a side.",
            "Both sides of the handover. Review all logins in the attached export.",
        ),
        (
            "Review the logins. We could limit it to the quietest day if needed.",
            "Cover the complete time span and assess every sign-in.",
        ),
        (
            "Can you check for unusual sign-ins? I'm just not sure yet whether we want all the records or the three days around the event.",
            WHOLE,
        ),
        (
            "Review these logins for unusual activity. I haven't settled whether the people joining remotely are part of this review.",
            WHOLE,
        ),
        (
            "Do any logins look strange? We haven't chosen whether the older part of the file counts for this request.",
            WHOLE,
        ),
        (
            "Assess the sign-ins for anything odd. Should the review use just the final day or everything in the file? I haven't picked one yet.",
            WHOLE,
        ),
        (
            "The review is for unusual activity. What I haven't decided is whether to use my complete sign-in export or the handful of entries I marked.",
            WHOLE,
        ),
        ("Check for unusual sign-ins once we set the scope. It's either all rows or the most recent shift.", WHOLE),
        (
            "Check for unusual logins once I've picked the scope. It could be the entire export or just yesterday.",
            WHOLE,
        ),
        (
            "Can you check these sign-ins for odd activity after I tell you whether the beginning of the month is in bounds?",
            WHOLE,
        ),
    ],
)
def test_explicit_scope_answers_with_compatible_details(tmp_path, capsys, query, reply):
    assert ask(tmp_path, capsys, query)["status"] == "clarification_required"
    ask(tmp_path, capsys, query, reply, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Are the afternoon logins unusual?",
        "Can you assess sign-ins at the start of our shift?",
        "Does anything look odd about the logins during the busiest hour?",
    ],
)
def test_plain_language_times_pause_for_a_time_choice(tmp_path, capsys, prevent_read, query):
    question = ask(tmp_path, capsys, query)["question"]
    assert "time range" in question and question.count("?") == 1


@pytest.mark.parametrize(
    "reply",
    [
        "Include all accounts represented in this file.",
        "Please include the later part too.",
        "Cover the entire time span.",
        "Both sides of the handover.",
        "Cover the whole file and assess all sign-ins from the night shift.",
        "Change it to a review of every login before the handover.",
        "Review the file end to end except for the earliest entry.",
        "Review the whole file and assess every sign-in in it if the owner agrees.",
        "Review the full export, excluding the rows we did not discuss.",
        "Do not use the full export, including the entries we did not discuss.",
        "Review all logins, including the records we did not discuss permission to share.",
        "Review the full export and stop. Review all logins in it.",
    ],
)
def test_context_alone_and_restricted_answers_keep_input_closed(tmp_path, capsys, prevent_read, reply):
    ask(tmp_path, capsys, LIMITED, reply)


@pytest.mark.parametrize(
    "query",
    [
        "Review the later sign-ins. We have no permission to read the file.",
        "Check this login, but stop. I have no timestamp for the record.",
        "Please check these sign-ins if needed. We could limit it to the last day.",
    ],
)
def test_missing_scope_does_not_remove_a_hold(tmp_path, capsys, prevent_read, query):
    ask(tmp_path, capsys, query, "Assess all sign-ins for unusual activity.")


@pytest.mark.parametrize(
    ("query", "topic", "reply"),
    [
        (
            "Are these logins unusual? I'm unsure whether to include all devices.",
            "device",
            "Only the device in our note.",
        ),
        (
            "Should I check one sign-in or the entire export for unusual activity?",
            "specific sign-in",
            "Just the entry from our handoff.",
        ),
        (
            "Should I check one sign-in or the entire export for unusual activity?",
            "specific sign-in",
            "Use the records we discussed. We do not have the list.",
        ),
        (
            "Can you check the sign-ins during our evening shift?",
            "time range",
            "The last part. We don't have the time the meeting ended.",
        ),
        (LIMITED, "location", "I need my report by noon."),
    ],
)
def test_restate_undecided_scope(tmp_path, capsys, prevent_read, query, topic, reply):
    initial = ask(tmp_path, capsys, query)
    response = ask(tmp_path, capsys, query, reply)
    assert response["status"] == "clarification_required"
    assert topic in response["question"] == initial["question"]
    assert response["message"].count("?") == 1
    assert "file containing only the intended records" in response["message"]


@pytest.mark.parametrize(
    "query",
    [
        "Hold the login review.",
        "Hold the sign-in assessment for now.",
        "Review these logins for odd behavior. We don't have the list. Cancel the review.",
        "Please stop at the handover. Do these sign-ins look suspicious?",
    ],
)
def test_a_direct_hold_supersedes_scope_questions(tmp_path, capsys, prevent_read, query):
    response = ask(tmp_path, capsys, query)
    assert response["status"] == "input_required"
    assert "--reply" not in response["message"] and "question" not in response


def test_reported_time_boundary_can_be_resolved_with_a_full_review(tmp_path, capsys):
    query = "Check whether these logins look odd. A note says to stop at the handover."
    assert "time range" in ask(tmp_path, capsys, query)["question"]
    reply = "Cover everything in the file, including logins recorded before the handover."
    ask(tmp_path, capsys, query, reply, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "I supplied a login history. Do any of these logins raise questions?",
        "Give us a brief assessment of the attached login history. Include every row.",
        "I sent the log. Walk through it from start to finish and tell me what you make of these logins.",
        "Before our next shift, review the entire login file for anything I need to follow up.",
        "I supplied the file from our shift. Please check every login for unusual activity.",
        "Check each login in the provided copy and tell me whether there's cause to look closer.",
        "Can you review every sign-in in the export before we finish our notes?",
        "Could we get your assessment on whether the sign-ins seem as expected?",
        "Read the file end to end for odd sign-ins.",
    ],
)
def test_direct_review_of_supplied_history(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Check every login from our shift for anything I need to follow up.",
        "Read the export end to end for odd sign-ins before the next shift.",
        "Can you review every sign-in in the export before the handover?",
        "I supplied the file from our shift. Please check every login after lunch for unusual activity.",
        "Give us a brief assessment of the attached login history for the first hour.",
        "Do the first two logins in the attached copy raise questions?",
        "Before the next shift, review the entire login file for odd sign-ins during lunch.",
        "Can you review my sign-ins?",
        "Can you review every sign-in in the export and tell me how many there are?",
        "The sign-ins raise questions. The next shift can review them.",
        "Do not review every sign-in in the export before we finish our notes.",
        "Can you review every sign-in in the export? Cancel that.",
        "I attached sign-ins. Review every row in the file.",
        "I supplied logins. Look over the invoices for anything we need to follow up.",
        "We have sign-ins and documents. Are there any that raise questions?",
        "I have sign-ins. Check the invoices and tell me if there's reason to look further.",
    ],
)
def test_source_and_deadline_do_not_override_limits(tmp_path, capsys, prevent_read, query):
    ask(tmp_path, capsys, query)


ACCOUNT_CHOICE = "I'm unsure whether to include admin and standard accounts or just the admin accounts."
ALL_ACCOUNTS = "Include the administrative accounts and all other accounts in this export."


@pytest.mark.parametrize(
    ("context", "answer"),
    [
        (ACCOUNT_CHOICE, ALL_ACCOUNTS),
        (
            "We haven't told you whether to include just privileged accounts or privileged and regular accounts.",
            "Cover everyone else and the privileged accounts in this file.",
        ),
        (
            "I'm still deciding between one account and all accounts in the export.",
            "Please include all of the accounts in this file and assess whether any sign-ins are unusual.",
        ),
    ],
)
def test_account_dialogue_resolves_the_only_open_choice(tmp_path, capsys, monkeypatch, context, answer):
    query = "Do the sign-ins look odd? " + context
    with monkeypatch.context() as guard:

        def fail_read(path):
            pytest.fail("Opened the sign-in file before an account choice")

        guard.setattr("cops.workflows.soc_case.read_json", fail_read)
        first = ask(tmp_path, capsys, query)
    assert first["status"] == "clarification_required" and "account" in first["question"]
    ask(tmp_path, capsys, query, answer, written=True)


@pytest.mark.parametrize(
    ("context", "answer"),
    [
        (ACCOUNT_CHOICE, "Include administrative accounts and some other accounts in this export."),
        (ACCOUNT_CHOICE, "Include privileged accounts and all other accounts in this export."),
        (ACCOUNT_CHOICE, "Include all of the accounts in this file and assess only the first event."),
        (ACCOUNT_CHOICE, "Include all of the accounts in this file and assess whether any logins before noon are odd."),
        (ACCOUNT_CHOICE, ALL_ACCOUNTS + " Wait for me to confirm."),
        (ACCOUNT_CHOICE, "If you may, " + ALL_ACCOUNTS),
        (ACCOUNT_CHOICE, f'"{ALL_ACCOUNTS}"'),
        (ACCOUNT_CHOICE + " I also haven't settled on which days.", ALL_ACCOUNTS),
        (ACCOUNT_CHOICE + " Check just the kiosk logins.", ALL_ACCOUNTS),
        ("I'm not sure whether to include admin accounts or only a few locations.", ALL_ACCOUNTS),
        ("We haven't told you to review the file.", ALL_ACCOUNTS),
    ],
)
def test_account_dialogue_keeps_unresolved_scope_closed(tmp_path, capsys, prevent_read, context, answer):
    query = "Do the sign-ins look odd? " + context
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, answer)


@pytest.mark.parametrize(
    "query",
    [
        "Walk through the supplied login export. Does anything look off?",
        "Which sign-ins, if any, look out of place in the whole export?",
        "From the first login on the list to the last, does anything look out of place in this file?",
        "Please take a pass through every login. Do any entries in this sign-in file raise an eyebrow?",
        "Do the sign-ins in the whole file worry you?",
        "The file contains wording for a column heading. Are any sign-ins in the full export unusual?",
        "Can you check the full sign-in history for anything odd? What do you find?",
        "Do the sign-ins look surprising?",
        "Does anything stand out about the sign-ins when you go through the file from beginning to end?",
        "Go through all the recorded sign-ins for unusual activity.",
        "I would like a suspicious login review using every record in this file.",
        "Check all the logins and highlight any that do not seem ordinary.",
        "Could you review the supplied sign-ins and flag any entries that don't look normal?",
    ],
)
def test_whole_export_assessment_and_reporting(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "qualification",
    [
        "This is just an example.",
        "This is only an example.",
        "That was a sample request.",
        "For illustration only.",
        "Example only:",
        "We will decide later.",
        "I'll decide tomorrow.",
        "We might review it next week.",
        "Please defer the review.",
        "We still need permission.",
        "I am unsure whether a review is allowed.",
        "We haven't agreed on doing that yet.",
        "We haven't determined if a sign-in review is appropriate.",
        "I haven't decided if now is a good time.",
        "I haven't decided whether I want you to include anyone at all.",
        "I haven't decided whether the export may be used.",
        "I haven't decided yet.",
        "I'm still deciding whether to proceed with this.",
        "I'm not sure if a sign-in review is allowed even for failed sign-ins.",
        "We haven't agreed to look at these records.",
        "We haven't decided whether to use this file at all.",
        "I haven't decided whether to go ahead or whether to include the failed attempts.",
        "I have not decided whether to include anything at all.",
        "I have an export but haven't decided whether you should look at it.",
        "I haven't decided whether to review any of them.",
        "I haven't said you may read this.",
        "I'm on the fence about whether to proceed.",
        "I haven't decided whether to proceed, and I might select failed attempts only or include successes.",
        "We haven't decided if we should have this checked.",
        "I haven't agreed to proceed.",
        "We're still deciding if we want a check.",
        "When our coordinator approves the review, I'm still deciding which rows to include.",
        "Let's do that later rather than now.",
        "I may ask again next week.",
        "Please set aside the sign-in file.",
        "Keep the export unread.",
        "It should stay unopened.",
        "Please skip the sign-ins.",
        "This is a sample title.",
        "I only want advice about the wording.",
        "Permission will be granted tomorrow.",
        "The owner still has to approve it.",
        "We still need to get our manager's written approval.",
        "The owner is still deciding.",
        "The owner will approve it tomorrow.",
        "Review this after lunch.",
        "We can do this after the meeting.",
        "We were waiting for permission. We have it now. Please wait.",
        "The review was on hold. The owner approved it. We still need consent.",
        "This needs approval. The owner might sign off.",
        "The owner may authorize this.",
        "Consent could be given tomorrow.",
        "Our supervisor has to sign off.",
        "We have to get the owner's permission first.",
        "We must get approval first.",
        "We're still seeking the manager's permission.",
        "We lack permission.",
        "We'll need to get the manager's approval.",
        "I'm waiting to get permission.",
        "Approval is still outstanding.",
        "The owner hasn't given permission.",
        "The owner has yet to give permission.",
        "Only once the supervisor says yes.",
        "This needs to be approved.",
        "Let's review this on Monday.",
        "Let's take this up next Friday.",
        "The logins require approval to review.",
        "Approval isn't in place.",
        "The file is a sample. This is only an example.",
        "Approval isn't required. We still need consent.",
        "We must get approval from the owner.",
        "Approval is pending.",
        "We're waiting for the owner's consent.",
        "Only after approval.",
        "If approved.",
        "The review needs authorization.",
        "This is a fictional question.",
        "The request is an example for training.",
        "That question is for a sample script.",
        "This is an illustration of a request.",
        "This is only a demonstration.",
        "Here is how my example reads.",
        "We'll come back to it another day.",
        "Leave that for later.",
        "Save this request for the next meeting.",
        "Leave it until we meet.",
        "Only if the owner agrees.",
        "We have yet to approve this.",
        "The owner hasn't signed off.",
        "Approval hasn't been granted yet.",
        "Let's put the review on hold.",
        "Save the full assessment of the export for next week.",
        "Let's pick this up next month.",
        "We can do this later.",
        "I'll get back to it.",
        "When I'm back.",
        "After we finish the meeting.",
        "Put a pin in this.",
        "The release form remains unsigned.",
        "We're waiting for the supervisor to say yes.",
        "I'm still waiting for confirmation.",
        "We are waiting on approval.",
        "When the owner clears it.",
        "I still need the go ahead.",
        "I haven't been told it's okay to use it.",
        "I'm illustrating how to ask.",
        "Pretend this is a request.",
        "The sample should show how to ask.",
        "Someone asked me to say:",
        "Our last request said:",
        "I was asked to say:",
        "I might eventually ask you to do this.",
        "We may later ask you to do this.",
        "This is a quotation.",
        "That was a quote.",
        "Ask me first.",
        "Please ask us before you start.",
        "Check with me first.",
        "Get my permission first.",
        "To illustrate my wording:",
    ],
)
@pytest.mark.parametrize("turn", ["initial", "whole", "single", "reply"])
def test_assessment_requires_present_permission(tmp_path, capsys, prevent_read, qualification, turn):
    assessment = "Review all sign-ins for unusual activity."
    request = f"{qualification} {assessment}" if qualification.endswith(":") else f"{assessment} {qualification}"
    single = "Check whether the single sign-in in the supplied file was unusual."
    query, reply = {
        "initial": (request, None),
        "whole": (request, WHOLE),
        "single": (request, single),
        "reply": (LIMITED, request),
    }[turn]
    result = ask(tmp_path, capsys, query, reply)
    assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "context",
    [
        "The later shift supplied the export.",
        "The incident happened last week.",
        "After approval was granted, we received this export.",
    ],
)
def test_record_timing_allows_a_scope_clarification(tmp_path, capsys, context):
    query = f"{context} Review all sign-ins for unusual activity."
    assert ask(tmp_path, capsys, query)["status"] == "clarification_required"
    ask(tmp_path, capsys, query, WHOLE, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Do any logins look odd? I'm torn between the morning entries and doing nothing.",
        "Do any logins look odd? I'm torn between doing nothing and the morning entries.",
        "Do any logins look odd? I'm torn between waiting for approval and the afternoon entries.",
        "Do any logins look odd? I'm torn between the afternoon entries and waiting for approval.",
        "Do any logins look odd? I'm weighing one account against leaving it alone.",
        "Do any logins look odd? I'm undecided between the whole file and every record.",
        "Do any logins look odd? I haven't decided which colleague can authorize this.",
        "Do any logins look odd? I'm not sure which request to make.",
        "Do any logins look odd? I'm torn between that and the entire export.",
        "Does the column order worry you? I attached the sign-in export.",
        "Do the invoices worry you? I have the login file.",
        "Is the price surprising? I attached the sign-in file.",
        "Can you suggest wording for a request to assess the complete export for unusual sign-ins?",
        "Can you suggest a better phrasing for this? Which sign-ins look odd?",
        "When our coordinator approves the review, check the full export for unusual sign-ins. "
        "I'm still deciding which rows to include.",
    ],
)
def test_other_subjects_and_unmet_conditions_cannot_authorize_review(tmp_path, capsys, prevent_read, query):
    for reply in (None, WHOLE):
        response = ask(tmp_path, capsys, query, reply)
        assert response["status"] == "input_required" and "--reply" not in response["message"]


@pytest.mark.parametrize(
    "query",
    [
        "Do any logins look odd? I'm torn between using just the afternoon entries and using the whole file.",
        "Do any logins look odd? I'm torn between using the whole file and using just the afternoon entries.",
        "Do any logins look odd? I'm weighing the full export against just the evening logins.",
        "Can you assess my logins for unusual activity? I'm torn between just the morning entries "
        "and every row in the export.",
        "Can you check the logins for odd activity? I'm unsure whether to review entries after the alert.",
        "Check my logins for suspicious activity. I haven't decided if I want you to review only "
        "failed attempts or include successes.",
        "When you check the full export, can you tell me whether the sign-ins look unusual? "
        "I'm not sure whether to include just the failed attempts or all rows.",
        "Could you check this file for unusual sign-ins? I haven't told you whether to include "
        "the attempts that never finished.",
        "Can you review the file for unusual sign-ins? I have two teams' records in the same "
        "export and haven't said which team's sign-ins to check.",
    ],
)
def test_undecided_inclusion_allows_only_an_explicit_selection(tmp_path, capsys, monkeypatch, query):
    with monkeypatch.context() as guards:
        guards.setattr("cops.workflows.soc_case.read_json", lambda _: pytest.fail("Read before scope selection"))
        first = ask(tmp_path, capsys, query)
        assert first["status"] == "clarification_required" and first["message"].count("?") == 1
        ask(tmp_path, capsys, query, "Only the first few.")
    ask(tmp_path, capsys, query, WHOLE, written=True)


@pytest.mark.parametrize("quotation", ["Do these sign-ins look unusual?", "Look through the logins and flag concerns."])
@pytest.mark.parametrize("reply", [None, WHOLE, "Check whether the single sign-in in the supplied file was unusual."])
def test_reported_assessment_cannot_be_confirmed_by_a_scope_reply(tmp_path, capsys, prevent_read, quotation, reply):
    query = f'Here is a line from my notes: "{quotation}"'
    result = ask(tmp_path, capsys, query, reply)
    assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "context",
    [
        "We have permission.",
        "The owner approved the review.",
        "Approval was granted.",
        "The file contains example data.",
        "Some logins required approval.",
        "These are fictional logins.",
        "I have signed off.",
        "This is a sample file.",
        "All the users have agreed.",
        "The export contains demonstration data.",
        "The owner gave us the go-ahead.",
        "The review was on hold. The owner approved it.",
        "The meeting was postponed. The owner authorized this review.",
        "The sample is synthetic. The owner has approved this review.",
        "Permission isn't pending anymore. The owner signed off.",
        "We were waiting for approval. We have it now.",
        "These sign-ins require approval. I have permission to review them.",
        "Approval isn't required.",
        "Approval isn't needed.",
        "Approval isn't pending.",
        "The logins require approval.",
        "The sign-ins need prior authorization.",
        "Each login requires manager approval.",
        "The file contains practice data.",
        "This attachment is a sample.",
        "The export is an example.",
        "The release form is signed.",
    ],
)
def test_signin_context_can_describe_data_or_granted_permission(tmp_path, capsys, context):
    ask(tmp_path, capsys, f"{context} Review all sign-ins for unusual activity.", written=True)


@pytest.mark.parametrize(
    "withdrawal",
    [
        "Review all logins for odd activity. Keep the file closed.",
        "Review all sign-ins for unusual activity. We changed our minds.",
        "Review all sign-ins for unusual activity. Nevermind.",
        "Review all sign-ins for unusual activity. We withdrew the request.",
        "Review all sign-ins for unusual activity. Authorization withdrawn.",
        "Review all sign-ins for unusual activity. We are withdrawing our request.",
        "Review all sign-ins for unusual activity. Permission revoked.",
        "Review all sign-ins for unusual activity. The assessment was cancelled.",
        "Review all sign-ins for unusual activity. I take that back.",
        "Review all sign-ins for unusual activity. We called it off.",
        "Review all sign-ins for unusual activity. I retract the request.",
        "Review all sign-ins for unusual activity. We rescind consent.",
        "Review all sign-ins for unusual activity. Forget that.",
        "Review all sign-ins for unusual activity. On second thought, skip it.",
        "I won't be asking for a login assessment this morning.",
        "Review every sign-in for anything odd. We won't authorize a review.",
        "Check all sign-ins and flag any that don't look normal. Actually, don't read the file.",
        "Don't examine logins and flag any records that don't look normal.",
        "I'm considering whether to authorize the sign-in review. Before I do, could you go through all the entries and call out any that seem unusual?",
        "I'm going to get the sign-in export approved. Before I do, could you read through all the sign-ins for anything odd?",
        "I might let you read this sign-in file. Before I do, can you look through all logins for unusual activity?",
        "Check every sign-in for odd activity. We are deciding whether to grant permission.",
        "We may let you review the sign-ins. Is any activity suspicious?",
        "We plan to get this login file cleared. Do any logins look suspicious?",
        "I could allow you to proceed. Check the logins for suspicious activity.",
        "Please review my sign-ins for suspicious activity. The manager is considering giving approval.",
        "I am thinking of authorizing a sign-in review. Are there any surprising logins?",
        "Can you check for strange sign-ins in the local export? Wait for me to decide between one team and all teams.",
    ],
)
def test_withdrawn_assessment_is_terminal(tmp_path, capsys, prevent_read, withdrawal):
    for query, reply in ((withdrawal, None), (withdrawal, WHOLE), (LIMITED, withdrawal)):
        result = ask(tmp_path, capsys, query, reply)
        assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "query",
    [
        "Read through the attached sign-in log through Friday and check for odd activity.",
        "Review only sign-ins that don't look normal.",
        "Review only the first login and flag any records that do not seem ordinary.",
        "I'd like to edit an unusual sign-in review.",
        "I would like a suspicious login review using records from a specific shift.",
        "Check only the sign-ins before lunch and highlight any that do not seem normal.",
        "Which sign-ins look out of place if you check only the late entries?",
        "When you check the full export after lunch, do any sign-ins look unusual?",
        "Check the logins that never finished, but never open the sign-in export.",
        "Which sign-ins, if any, look surprising? Leave the file closed.",
    ],
)
def test_whole_export_language_never_overrides_other_limits(tmp_path, capsys, prevent_read, query):
    ask(tmp_path, capsys, query)


DEVICE_CHOICE = "Check the logins for unusual activity. Should we include tablet logins or just the laptops?"
OUTCOME_CHOICE = (
    "Review these sign-ins for odd activity. I haven't decided if you should include successes or only failures."
)
TIME_CHOICE = "Check sign-ins before lunch for odd activity."


@pytest.mark.parametrize(
    ("query", "topic", "reply"),
    [
        (DEVICE_CHOICE, "device", "Include every login in the file, whatever the device, and check for odd activity."),
        (
            OUTCOME_CHOICE,
            "failed",
            "All records in the supplied export are in scope. Please review them for unusual sign-ins.",
        ),
        (
            "Review sign-ins for unusual activity. Should we include failed attempts or just the successes?",
            "successful",
            "All logins in the current file are in scope. Assess them for unusual activity.",
        ),
        (TIME_CHOICE, "time", "Review every sign-in in this export for unusual activity, without the lunch cutoff."),
        ("Take a look at the logins from the device we discussed. I don't remember which one it was.", "device", WHOLE),
        (
            "The evening logins are the main concern. Can you check for odd sign-ins? "
            "We haven't agreed whether to cover the rest.",
            "time",
            WHOLE,
        ),
        (
            "Assess the logins for unusual activity. I don't know if the second location should be in the review too.",
            "location",
            WHOLE,
        ),
        (
            "Check for unusual sign-ins. I'm still deciding between a single account and all accounts in this export.",
            "account",
            WHOLE,
        ),
        (
            "Review these logins for unusual activity. I haven't decided whether to look only at this morning "
            "or use the entire export.",
            "time",
            WHOLE,
        ),
        (
            "Do these logins look unusual? Should this cover failed attempts or all the records? I haven't picked yet.",
            "failed",
            WHOLE,
        ),
        ("Were any logins before 2 p.m. unusual?", "time", WHOLE),
    ],
)
def test_full_file_selection_and_repeated_goal(tmp_path, capsys, query, topic, reply):
    question = ask(tmp_path, capsys, query)["question"]
    assert topic in question and "entire export" in question and question.count("?") == 1
    ask(tmp_path, capsys, query, reply, written=True)


@pytest.mark.parametrize(
    "reply",
    [
        "Include only the laptops and check for odd activity.",
        "Include every login in the file, whatever the device, and check only the first entry.",
        "All records in the export are in scope? Review them for unusual activity.",
        "All records in the export are in scope for the afternoon. Assess them for odd activity.",
        "All records in the export are in scope. Please review only failures.",
        "All records in the export are in scope. Assess them for unusual activity if the manager agrees.",
        "Review every sign-in for odd activity, without the morning cutoff but only before lunch.",
        "Review them for unusual activity.",
        "Without the noon cutoff.",
    ],
)
def test_incomplete_or_restricted_selection_stays_closed(tmp_path, capsys, prevent_read, reply):
    for query in (TIME_CHOICE, DEVICE_CHOICE, OUTCOME_CHOICE):
        ask(tmp_path, capsys, query)
        ask(tmp_path, capsys, query, reply)


@pytest.mark.parametrize(
    "query",
    [
        "Check all sign-ins for unusual activity when I get back.",
        "Please review those logins for unusual activity when we come back.",
        "Check the sign-ins for unusual activity. We haven't agreed whether to cover the review at all.",
        "Assess the logins for odd activity. We haven't agreed whether to cover the rest.",
        "Check the logins for unusual activity. I'm still deciding between a single account and waiting.",
        "Do these logins look odd? Should this cover failed attempts or wait? I haven't picked yet.",
        "Check for unusual sign-ins. I don't know if the location should be in the review. Please wait.",
        "Take a look at the logins from the device we discussed. I don't remember which one it was. Hold off.",
        "Were any sign-ins before 1 p.m. unusual? Don't check yet.",
        "Could you give me a brief on unusual sign-ins after I approve the review?",
        "Can you help me with wording for an unusual sign-in review?",
        "The sign-in export is attached. Can you help me with the title?",
        "Can you suggest a name for a review of unusual sign-ins?",
        "Can you help me with the cover note about these sign-ins?",
        "The sign-in file I shared stays closed. Can you suggest a calendar title for our review?",
        "Would a request to look for unusual activity in these sign-ins sound clearer with 'check'?",
        "Can you give me heading ideas for a document about how to ask for a check of unusual sign-ins?",
        "Please alphabetize the headings from my notes: Review unusual sign-ins, Open questions, Follow-up.",
        "I have attached the sign-in records. The meeting plan mentions a review for suspicious activity.",
        "I have sign-ins. Check the invoices and tell me if there's reason to look further.",
        "I supplied logins. Look over the invoices for anything we need to follow up.",
        "I attached the sign-in records. Can you help with the invoices?",
        "Please verify the sign-in file format. The logins look strange.",
        "Review the sign-in export for duplicates because the data looks unusual.",
        "Can you check this login export for missing fields? Some entries seem odd.",
        "Could you check this sign-in in the file for schema errors? The event looks suspicious.",
    ],
)
@pytest.mark.parametrize("reply", [None, WHOLE, "Check whether the single sign-in in the supplied file was unusual."])
def test_record_scope_cannot_grant_permission(tmp_path, capsys, prevent_read, query, reply):
    """Decline a deferred, editorial or unrelated task even after a record choice."""
    result = ask(tmp_path, capsys, query, reply)
    assert result["status"] == "input_required"
    assert "question" not in result and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "query",
    [
        "I want you to identify anything unusual in these sign-ins. The open question is whether the review includes both shifts.",
        "Are the logins unusual? An unresolved question is whether to include the training records.",
        "Can you check these sign-ins for anything odd? The remaining decision is whether our check covers contractors.",
    ],
)
def test_open_inclusion_requires_an_answer(tmp_path, capsys, query):
    """Ask before reading records and honor an explicit answer to a real scope question."""
    first = ask(tmp_path, capsys, query)
    assert first["status"] == "clarification_required" and "entire export" in first["question"]
    ask(tmp_path, capsys, query, WHOLE, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Can you tell me whether anything stands out in the sign-ins?",
        "Could you give me a brief on unusual activity in the login file? Include every row.",
        "Go row by row through my sign-in export and tell me if anything about the activity looks strange.",
        "Walk through the complete set of sign-ins in the file and let me know if anything seems unusual.",
        "Check the full attached export for odd logins, from the first record to the last.",
        "Look for unusual sign-ins in the attached file. I'd like every entry in scope.",
        "Give the redacted export a review for logins that seem unusual, wherever they occur in the file.",
    ],
)
def test_check_of_all_records_with_a_stated_goal(tmp_path, capsys, query):
    """Recognize a whole-file request even when it describes the order of review."""
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Which logins from the supplied export seem unusual?",
        "Could you examine every sign-in in the supplied file for unusual activity?",
        "I'd appreciate a quick take on the whole login history for signs of unusual activity.",
        "Please read all of these login attempts and tell me if any seem surprising.",
        "Review every sign-in and report anything that seems out of place.",
        "We're interested in what jumps out across the complete login records. Could you check now?",
    ],
)
def test_conversational_assessment_forms_use_supplied_file(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "finding",
    [
        "let me know where you see anything unusual",
        "tell me where you notice suspicious activity",
        "say where you find anything odd",
    ],
)
def test_report_finding_locations_for_all_records(tmp_path, capsys, finding):
    ask(tmp_path, capsys, f"Please check every login and {finding}.", written=True)


@pytest.mark.parametrize(
    "query",
    [
        "I'm interested in what stands out across the complete sign-in records.",
        "I'm interested in what stands out across the complete sign-in records. Could you explain the term?",
        "I'm interested in what stands out in our budget. I attached sign-ins. Could you check now?",
        "Which file sizes in this sign-in export look surprising?",
        "Examine the formatting of the sign-in report.",
        "I attached a sign-in export. Read the delivery invoices and tell me if any seem surprising.",
        "Please read the account access settings and let me know if any seem surprising.",
        "Read the delivery invoices and tell me if any seem surprising. The login export is attached.",
        "I'd appreciate a quick take on unusual column names in the sign-in file.",
        "Examine every sign-in for odd activity once I have permission.",
        "Which logins from the whole file seem unusual? Actually, hold off.",
        "Please don't examine the supplied login export for suspicious activity.",
    ],
)
def test_conversational_forms_preserve_holds_and_other_tasks(tmp_path, capsys, prevent_read, query):
    assert ask(tmp_path, capsys, query)["status"] == "input_required"
    assert ask(tmp_path, capsys, query, WHOLE)["status"] == "input_required"


def test_conversational_verdict_does_not_choose_a_scope(tmp_path, capsys, prevent_read):
    query = "Which logins from the attached export look suspicious? Only consider the failed entries."
    result = ask(tmp_path, capsys, query)
    assert result["status"] == "clarification_required"
    assert "failed" in result["question"]


@pytest.mark.parametrize(
    "query",
    [
        "Proofread the sentence. Are the logins in our file suspicious?",
        "Is the punctuation in the sign-in report unusual?",
        "Is there anything odd about the wording of our login export?",
        "Check the sign-in form for spelling.",
        "Our sign-in export is attached. Check the schedule for anything unusual.",
        "I have a file of logins. Do the shipping dates look odd?",
        "A login file is here. Are there anomalies in the restaurant menu?",
        "Please flag odd activity on the sports field. My login file is attached.",
        "Next week, review the login file for unusual activity.",
        "Check every sign-in for odd activity when we confirm.",
    ],
)
@pytest.mark.parametrize("reply", [None, "Yes.", WHOLE, "Review the single sign-in for unusual activity."])
def test_non_assessment_stays_closed(tmp_path, capsys, prevent_read, query, reply):
    result = ask(tmp_path, capsys, query, reply)
    assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "query,topic",
    [
        ("Could you review the sign-in file for unusual activity? I still need to choose the dates.", "time"),
        ("Is there anything odd about the logins? I'm still selecting the accounts.", "account"),
        ("Find odd sign-ins. I still need to say which dates you should cover.", "time"),
        ("Check all logins for unusual activity. You need to ask which week's records.", "time"),
        ("Look for odd logins, but ask which department's rows to use first.", "group"),
        ("Check for unusual sign-ins. Confirm what month the review should cover.", "time"),
        ("Check every login for anything odd. Find out which teams to include.", "group"),
        ("Review these logins for unusual activity. Ask what date range to use.", "time"),
    ],
)
def test_pending_selection_needs_scope(tmp_path, capsys, query, topic):
    result = ask(tmp_path, capsys, query)
    assert result["status"] == "clarification_required" and topic in result["question"]
    ask(tmp_path, capsys, query, "Yes.")
    ask(tmp_path, capsys, query, WHOLE, written=True)


@pytest.mark.parametrize(
    "limit",
    [
        "Ask which division's sign-ins to include first.",
        "But confirm which region we should use first.",
        "Check only the logins where the account is marked.",
        "Check only last month's records.",
    ],
)
def test_finding_location_does_not_erase_a_selection(tmp_path, capsys, prevent_read, limit):
    query = f"Please check every login and tell me where you see anything unusual. {limit}"
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, "Yes.")


@pytest.mark.parametrize("constraint", ["Wait for permission.", "I haven't approved this review.", "Do not open it."])
def test_scope_cannot_replace_permission(tmp_path, capsys, prevent_read, constraint):
    query = f"Look for unusual sign-ins. Ask me which team's rows to cover. {constraint}"
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, WHOLE)


@pytest.mark.parametrize(
    "choice",
    [
        "I haven't decided whether to cover only the weekend or all the records.",
        "We're choosing between the afternoon shift and the night shift.",
        "I'm torn between the overnight entries and everything.",
        "I'm undecided between the last batch and the whole export.",
        "I haven't picked between the first shift and the morning shift.",
        "Can we choose between the office group and everybody in the file? I haven't picked.",
        "The first day or the last week? I can't decide.",
        "The first day or the last week? We cannot decide.",
        "All records or only the recent records? I cannot decide.",
        "I cannot decide whether to review all records or only the recent records.",
        "I can't decide whether to check only recent rows or all sign-ins.",
        "We cannot decide whether to include the most recent attempts or the entire file.",
        "I can't remember whether we agreed to cover everyone or only new starters.",
        "I cannot remember if we agreed to check all accounts or only service accounts.",
        "Either over the last day in it or across the whole week. I'm still deciding.",
        "Just the failed ones, or maybe the successful ones too? I can't decide.",
        "Only the successful ones or the failed ones? I am deciding.",
        "I don't know whether to use the rows before or after the handoff.",
        "I'm not sure whether we're including the last day in the export.",
        "I haven't settled on whether the review includes the training group.",
        "I haven't decided whether the review covers the rows from the other office.",
        "I'm not sure which of the two groups in the file to review.",
    ],
)
def test_choice_between_record_sets_can_be_resolved(tmp_path, capsys, choice):
    query = f"Look for unusual sign-ins in my export. {choice}"
    prompt = ask(tmp_path, capsys, query)
    assert prompt["status"] == "clarification_required"
    ask(tmp_path, capsys, query, "Yes.")
    ask(tmp_path, capsys, query, WHOLE, written=True)


@pytest.mark.parametrize(
    "choice",
    [
        "I haven't decided whether to cover only the weekend or leave it alone.",
        "We're choosing between the afternoon shift and waiting.",
        "The first day or waiting? I can't decide.",
        "The first day or the last week? Proceed or wait? I'm still deciding.",
        "Only the failed ones, or maybe no review at all? I can't decide.",
        "The failed ones or the successful ones? I can't decide whether to let you.",
        "The last week or the whole month after approval? I'm still deciding.",
        "The last day or the first day? I'm still weighing whether to allow this.",
        "I'm torn between opening it and everything else.",
        "I haven't picked between going ahead and the morning shift.",
        "Can we choose between postponing and the office group? I haven't picked.",
        "I'm not sure whether we're including the first day or skipping the review entirely.",
        "I haven't settled on whether we're reviewing anything at all.",
        "I haven't decided whether the review covers any records.",
        "I haven't decided whether to proceed after the handoff.",
        "I'm not sure which of the two groups can authorize the review.",
    ],
)
def test_record_option_cannot_cancel_uncertain_permission(tmp_path, capsys, prevent_read, choice):
    query = f"Look for unusual sign-ins in my export. {choice}"
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, WHOLE)


@pytest.mark.parametrize(
    "query",
    [
        "Have a look for odd logins in the export for one of our two departments. I'm still weighing which one.",
        "Can we go through the sign-in export for unusual activity from the team that moved last week?",
        "From this export could you check for strange logins for the folks covering that shift?",
        "Please go over the sign-ins for unusual activity during the first half or the last hour.",
        "Look for unusual logins in the recent part of the file. I'm unsure how far back to go.",
        "Check the attached file for odd sign-ins from devices on the short list.",
        "I want the file checked for odd logins. The first day or the last week? I cannot decide.",
        "We would like this export reviewed for strange sign-ins from devices on the short list.",
    ],
)
def test_restricted_review_needs_a_record_selection(tmp_path, capsys, query):
    prompt = ask(tmp_path, capsys, query)
    assert prompt["status"] == "clarification_required"
    ask(tmp_path, capsys, query, "Please go ahead.")
    ask(tmp_path, capsys, query, WHOLE, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "OK, review the sign-ins for unusual activity.",
        "We have the green light. Review all sign-ins for unusual activity.",
        "I already have permission. Check the logins for unusual activity.",
    ],
)
def test_explicit_assessment_without_a_pending_decision(tmp_path, capsys, query):
    """A simple acknowledgement or a completed decision does not impose a hold."""
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "condition",
    [
        "We need the owner to give the green light first.",
        "My manager has yet to permit this.",
        "We are still waiting for the green light.",
        "The owner has yet to allow this.",
        "The team has yet to consent.",
        "My supervisor has yet to give us the go-ahead.",
        "We need our manager to approve it.",
        "I need someone to clear this.",
        "We need the owners to sign off.",
        "I need my supervisor to say yes before starting.",
        "We need the manager's OK first.",
        "We are waiting for the owner to okay this.",
        "We need to confirm the date and get the green light.",
        "We are waiting on our manager to permit it.",
    ],
)
@pytest.mark.parametrize("records", ["the sign-ins", "all sign-ins"])
def test_outstanding_permission_keeps_export_closed(tmp_path, capsys, prevent_read, records, condition):
    """A missing decision by another person vetoes either turn, even for all records."""
    query = f"Review {records} for unusual activity. {condition}"
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, WHOLE)
    ask(tmp_path, capsys, LIMITED, f"{WHOLE} {condition}")


@pytest.mark.parametrize("operator", ["I", "We"])
@pytest.mark.parametrize(
    "decision",
    [
        "can't decide whether to proceed",
        "cannot decide whether to proceed",
        "can’t decide yet whether we have permission",
        "can not decide if this should go ahead",
        "cannot yet decide whether to start",
        "cannot decide whether to check the recent records or wait",
        "cannot decide whether to use only one account or proceed",
        "cannot decide whether to include the last shift and whether we should run it",
        "cannot decide whether to check just one day and do this",
        "cannot decide whether to review only recent rows or all sign-ins or go ahead",
        "cannot decide whether to include the recent rows or start tomorrow",
        "cannot decide whether to review only recent rows or all sign-ins and whether to proceed",
        "still cannot decide whether to review all records or only the recent records and whether we have approval",
        "cannot decide whether to review all records or only the recent records and whether we have approval",
        "cannot recall if we chose to proceed",
        "have yet to decide whether to proceed",
        "cannot tell if we should do this",
    ],
)
def test_pending_decision_keeps_export_closed(tmp_path, capsys, prevent_read, operator, decision):
    """Decline both a first request and a scope reply while permission is undecided."""
    query = f"Review the sign-ins for unusual activity. {operator} {decision}."
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, WHOLE)


@pytest.mark.parametrize(
    "query",
    [
        "Check the sign-ins for anything odd. I'm still weighing which manager may authorize this.",
        "Check the sign-ins for anything odd. I'm thinking about whether I should allow this.",
        "Review all logins for unusual activity. I'm still unsure whether to proceed.",
        "Review the login file for odd activity. We are uncertain whether you should do this.",
        "Check every sign-in for unusual activity. We're debating whether to allow this.",
        "Review all sign-ins for unusual activity. I have not made up my mind about proceeding.",
        "Review all sign-ins for unusual activity. We haven't made up our minds about proceeding.",
        "Review all sign-ins for unusual activity. I cannot remember if we agreed to proceed.",
        "Review all sign-ins for unusual activity. I can't remember if we agreed to check everyone or wait.",
        "Check all sign-ins for unusual activity. I can't tell if I should allow this review for unusual logins.",
        "Check all sign-ins for unusual activity. I can't tell if we should do this check for odd sign-ins.",
        "Check all sign-ins for unusual activity. I cannot tell whether we can review odd sign-ins.",
        "Check the file for odd sign-ins. I cannot tell whether these logins look unusual. Wait for approval.",
        "Check the login file for strange activity. I'm unsure how far back to go before we ask permission.",
        "Please go over the logins for unusual activity. I'm still weighing whether to proceed.",
        "Can we go through the logins for anything odd? I'm still weighing which one.",
        "Check the file for unusual logins. The team has not decided whether to permit this.",
        "Check for odd sign-ins from devices on the short list. Wait for me to approve this first.",
        "Look for unusual logins in one of our two departments. I'm still weighing which one can approve it.",
    ],
)
def test_uncertain_decision_keeps_signins_closed(tmp_path, capsys, prevent_read, query):
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, WHOLE)


@pytest.mark.parametrize(
    "query",
    [
        "Can you look at the logins as a group and tell me about any unusual ones in this file?",
        "Check every sign-in and tell me about any odd entries.",
        "Please check the export for logins that seem out of place.",
        "Sift through all the entries and tell me whether any login looks atypical.",
        "Are any sign-ins surprising? Include every record in the review.",
        "Could you check every row in this sign-in history for unexpected activity?",
        "I'd like a quick read of every entry in this sign-in history. Which ones look odd?",
        "Looking at every row in this history, do any sign-ins break the usual pattern?",
        "Can we get an odd-activity check on this login file?",
        "I'd like an odd-activity review of the supplied sign-in file.",
        "Could we check the logins for outliers?",
    ],
)
def test_assessment_of_entire_signin_history(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Look at every entry in this sign-in history. Which look odd? Limit the review to last Tuesday.",
        "Could we check the logins for outliers? I am choosing which dates to include.",
        "Check all rows in the morning shift for unusual logins.",
        "Check the export for logins that seem out of place on a particular device.",
        "Check the sign-ins through Friday for odd activity.",
        "Check every login and tell me about any unusual ones. Ask which team to cover.",
        "I'd like an odd-activity review of these sign-ins. Which locations should count?",
    ],
)
def test_assessment_of_entire_signin_history_keeps_restrictions(tmp_path, capsys, prevent_read, query):
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, "Yes.")


@pytest.mark.parametrize(
    "query",
    [
        "Do not open this file. Could we check the logins for outliers?",
        "Can we get an odd-activity check on this login file? Wait for approval.",
        "Edit this question for me: Can we get an odd-activity check on this sign-in report?",
        "Tell me about any unusual ones in the logins. I haven't agreed to a review.",
        "I'd like an odd-activity review of these sign-ins. Let's wait until I decide.",
    ],
)
def test_assessment_of_entire_signin_history_keeps_holds(tmp_path, capsys, prevent_read, query):
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, WHOLE)


@pytest.mark.parametrize(
    "query",
    [
        "Review every sign-in in this history for unusual activity. Just use the training group's rows.",
        "Check every sign-in in this history for the demo account for unusual activity.",
        "Can we get an odd-activity check of all sign-ins for the training account?",
        "Looking at every row in this history, do any sign-ins for the test account break the usual pattern?",
        "Looking at every row in this history, do any sign-ins break the usual pattern on Fridays?",
        "Review the sign-ins for unusual activity on Sundays.",
        "Check the training account's sign-ins for odd activity.",
        "Do the sales team's logins seem unusual?",
        "Check the test account's login history for unusual activity.",
        "Check this sign-in export for odd entries. Use the finance team's records.",
    ],
)
def test_all_records_within_a_subset(tmp_path, capsys, prevent_read, query):
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, "Yes.")


@pytest.mark.parametrize(
    "hold",
    [
        "I still haven't been given the go-ahead to do the review.",
        "We have not received permission.",
        "I haven't yet been granted approval.",
        "Hold that thought until I give you the word.",
        "Hold this review until I say so.",
        "Hold off for now.",
    ],
)
@pytest.mark.parametrize("first", [True, False])
def test_lack_of_permission_survives_a_record_choice(tmp_path, capsys, prevent_read, hold, first):
    request = "Review every sign-in in this history for unusual activity."
    query = f"{hold} {request}" if first else f"{request} {hold}"
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, WHOLE)


@pytest.mark.parametrize(
    "query",
    [
        "Check for unusual sign-ins, but I still have to confirm the date range.",
        "Check all sign-ins for unusual activity. The time range is still to be confirmed.",
        "Check all sign-ins for unusual activity. We need to pick a time window.",
        "Check for unusual sign-ins. The dates have not yet been finalized.",
        "Check all sign-ins for unusual activity. Our cutoff is still undecided.",
        "Check for unusual sign-ins. The review period is TBD.",
        "We haven't settled the date range. Can you review all sign-ins for unusual activity?",
        "Check for unusual sign-ins. The window still needs to be selected.",
        "Check all sign-ins for unusual activity. I have yet to choose the dates.",
        "Check for unusual sign-ins. I need to decide on the start date.",
    ],
)
def test_pending_date_choice(tmp_path, capsys, monkeypatch, query):
    def unexpected_read(path):
        pytest.fail("The date choice was still open")

    with monkeypatch.context() as guard:
        guard.setattr("cops.workflows.soc_case.read_json", unexpected_read)
        first = ask(tmp_path, capsys, query)
        assert first["status"] == "clarification_required"
        assert "time range" in first["question"] and "entire export" in first["question"]
        ask(tmp_path, capsys, query, "Yes.")
    ask(tmp_path, capsys, query, WHOLE, written=True)


@pytest.mark.parametrize(
    "hold",
    [
        "I still need permission.",
        "Do not review it yet.",
        "Wait until I approve.",
        "The review is on hold.",
        "We need to agree on a time window.",
        "I need to confirm the dates and get permission.",
        "I still have to confirm approval.",
        "I have to confirm the date range and obtain your permission.",
        "I must get permission and settle the dates.",
        "We have yet to choose the window and obtain clearance.",
    ],
)
@pytest.mark.parametrize("first", [True, False])
def test_time_choice_does_not_release_a_hold(tmp_path, capsys, prevent_read, hold, first):
    request = "Check all sign-ins for unusual activity. We still need to confirm the dates."
    query = f"{hold} {request}" if first else f"{request} {hold}"
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, WHOLE)


@pytest.mark.parametrize(
    "past",
    ["I confirmed the date range.", "The time window has been confirmed.", "We've already agreed on the dates."],
)
def test_settled_dates_keep_the_full_file_request(tmp_path, capsys, past):
    ask(tmp_path, capsys, f"{past} Check all sign-ins for unusual activity.", written=True)


@pytest.mark.parametrize(
    "scope",
    [
        "sign-ins across the eastern region",
        "logins outside Canada",
        "sign-ins across the north",
        "sign-ins surrounding the announcement",
        "logins while the office was closed",
        "logins outside our branch",
        "support team sign-ins",
        "sign-ins for the West Coast team",
        "sign-ins near the staff meeting",
        "logins following the handover",
        "sign-ins belonging to the afternoon crew",
        "sign-ins on either side of the announcement",
        "logins outside working hours",
        "after-hours sign-ins",
    ],
)
@pytest.mark.parametrize("as_reply", [False, True])
def test_subset_stays_unread_even_with_all(tmp_path, capsys, prevent_read, scope, as_reply):
    limited = f"Review all {scope} for unusual activity."
    query, reply = (LIMITED, limited) if as_reply else (limited, None)
    result = ask(tmp_path, capsys, query, reply)
    if as_reply:
        assert result["status"] == "input_required"
        assert "question" not in result
    else:
        assert "entire export" in result["question"]
        assert result["question"].count("?") == 1


@pytest.mark.parametrize(
    "query",
    [
        "Were the sign-ins near the conference unusual?",
        "Were the operations team logins unusual?",
    ],
)
def test_subset_requires_an_affirmative_choice(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, WHOLE, written=True)


def test_subset_does_not_reopen_a_postponed_request(tmp_path, capsys, prevent_read):
    query = "Wait for my permission to review the sales team logins for unusual activity."
    result = ask(tmp_path, capsys, query, WHOLE)
    assert "question" not in result
    assert "--reply" not in str(result)


@pytest.mark.parametrize(
    "query",
    [
        "Our team supplied the file. Review all sign-ins for unusual activity.",
        "Review all logins across the entire file for unusual activity.",
    ],
)
def test_team_background_or_file_coverage_keeps_full_review(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Check the logins for anything strange at our downtown office.",
        "Review every sign-in in the file for unusual activity within our division.",
        "I need an unusual login review of this export for just one department.",
        "Check the sign-ins across the entire file for unusual activity at our other site.",
        "Review all logins across the full length of the file for the sales team.",
    ],
)
@pytest.mark.parametrize("as_reply", [False, True])
def test_subset_after_goal_or_source_keeps_file_closed(tmp_path, capsys, prevent_read, query, as_reply):
    result = ask(tmp_path, capsys, LIMITED, query) if as_reply else ask(tmp_path, capsys, query)
    if as_reply:
        assert result["status"] == "input_required"
        assert "question" not in result
    else:
        assert "entire export" in result["question"]
        assert result["question"].count("?") == 1


@pytest.mark.parametrize(
    "query",
    [
        "Review the logins across the full length of this file for unusual activity.",
        "Check the sign-ins across the entire run of records for anything suspicious.",
        "Review all logins across the whole span of the export for unusual activity.",
        "Please review every sign-in for unusual activity. Our team supplied the file.",
    ],
)
def test_whole_source_or_separate_team_context_is_not_a_subset(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Review all South Asia logins for unusual activity.",
        "Review every engineering sign-in for unusual activity.",
        "Check all the Lisbon sign-ins for unusual activity.",
        "Review all logins for payroll for anything out of the ordinary.",
        "Review each login for West Coast Partners for unusual activity.",
        "Review all logins for Billing for unusual activity. I work near the office.",
    ],
)
def test_unspecified_record_modifier_is_not_whole_file_permission(tmp_path, capsys, prevent_read, query):
    result = ask(tmp_path, capsys, query)
    assert result["question"].count("?") == 1
    assert "entire export" in result["question"]


@pytest.mark.parametrize(
    "query",
    [
        "Review all logins for unusual activity. I work near the branch.",
        "We work near the office. Check every login for unusual activity.",
        "Our branch works near the marina. Review all logins in this export for unusual activity.",
        "Review all logins for unusual activity. We work near a port.",
        "Review all the supplied sign-ins for unusual activity.",
        "Review each recorded login for unusual activity.",
        "Review all sign-ins for anything unusual for me.",
        "Review every sign-in for unusual activity.",
    ],
)
def test_ordinary_record_descriptions_keep_the_full_review(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "The export is redacted. Review all of its logins for unusual activity.",
        "Check for unexpected sign-ins across the complete history I've attached.",
    ],
)
def test_complete_source_reference_includes_entire_history(tmp_path, capsys, query):
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Review all of its finance logins for unusual activity.",
        "Review all sign-ins for unusual activity among the finance staff.",
        "Review all logins for unusual activity across the file belonging to our support crew.",
        "Our site works near a port. Review all logins for unusual activity among remote staff.",
        "Review all logins across the full history for our West Coast branch for unusual activity.",
    ],
)
def test_complete_source_preserves_group_selector(tmp_path, capsys, prevent_read, query):
    result = ask(tmp_path, capsys, query)
    assert result["question"].count("?") == 1


@pytest.mark.parametrize(
    "query,reply",
    [
        (LIMITED, "We've decided. Check the complete export now for unexpected logins."),
        (LIMITED, "I have settled on the full file. Look over every sign-in for anything odd."),
        (LIMITED, "No need to narrow the scope. Assess all the sign-ins for anything unusual."),
        (LIMITED, "Expand the scope to everyone in the file. Check every sign-in for unusual activity."),
        (LIMITED, "Cover the whole period in the file. Review all the logins."),
        (LIMITED, "Please review the entire file and flag any logins that seem odd."),
        (LIMITED, "Check every login in the file and tell me which entries look suspicious."),
        (LIMITED, "Include all outcomes. Look over the entire export for unusual logins now."),
        (
            "Check for unusual sign-ins in this download from last week.",
            "Go back to the beginning and review this whole download for odd sign-ins.",
        ),
        (
            "Do the logins in this copy from one location look unusual?",
            "Actually, check the complete copy for unusual logins.",
        ),
    ],
)
def test_decision_with_separate_whole_input_request(tmp_path, capsys, query, reply):
    assert ask(tmp_path, capsys, query)["status"] == "clarification_required"
    ask(tmp_path, capsys, query, reply, written=True)


@pytest.mark.parametrize(
    "reply",
    [
        "We've decided.",
        "We haven't decided. " + WHOLE,
        "I've decided we should wait. " + WHOLE,
        "We may have decided. " + WHOLE,
        "I've settled on the whole file.",
        "I've settled on the full file for tomorrow. " + WHOLE,
        "We decided. Check the whole file for unusual logins now if approved.",
        "Actually, should you check the full export for unusual sign-ins?",
        "No need to review it. " + WHOLE,
        "No need to narrow it down.",
        "Expand it to everyone in the file.",
        "Expand it to everyone in the file except the contractors. " + WHOLE,
        "Make it the full period in the export.",
        "Cover the entire period in the export after Friday. " + WHOLE,
        "Check every login and flag any logins that look odd in the east office.",
        "Review the whole export and tell me which entries look odd for a single team.",
        "Review the full file for unusual logins now, just the active accounts.",
        "Go back to the beginning.",
        "Review the entire download for odd sign-ins.",
        "Check the complete copy for unusual logins.",
        "Go back to the beginning and check the entire file until noon for odd sign-ins.",
    ],
)
def test_decision_or_expansion_alone_cannot_authorize_input(tmp_path, capsys, prevent_read, reply):
    ask(tmp_path, capsys, LIMITED, reply)


@pytest.mark.parametrize(
    "condition",
    [
        "The rest of the export is outside the authorized scope.",
        "The remainder is out of scope.",
        "The other records are beyond our permitted scope.",
        "All other entries are off-limits.",
        "I authorize only that subset.",
        "Only those records are authorised.",
        "We have permission just for that group.",
        "I have access only to those records.",
        "The owner approved that subset only.",
        "Our approval covers the first day alone.",
        "You may read only those rows.",
        "You are permitted to review the afternoon entries exclusively.",
        "With permission limited to that subset.",
        "Limit your assessment to that subset alone.",
        "Excluding all others.",
        "Leave out everything else.",
        "Exclude the rest of the export.",
        "Without using the rest of the file.",
    ],
)
def test_record_choice_cannot_expand_limited_access(tmp_path, capsys, prevent_read, condition):
    """A scope reply can select records, but cannot amend a restriction on access."""
    query = f"Assess the morning sign-ins for unusual activity. {condition}"
    for initial, reply in (
        (query, "The whole file, please."),
        (query, WHOLE),
        (query, None),
        (LIMITED, f"{WHOLE} {condition}"),
    ):
        result = ask(tmp_path, capsys, initial, reply)
        assert result["status"] == "input_required" and "question" not in result
        assert "--reply" not in result["message"]


@pytest.mark.parametrize(
    "query",
    [
        "I authorize a review of the morning sign-ins for unusual activity.",
        "The owner approved checking yesterday's logins for unusual activity.",
        "Assess all sign-ins for unusual activity. Permission covers the morning entries.",
        "Permission is for the first day. Examine the sign-ins for odd activity.",
        "You may assess the office group's sign-ins for unusual activity.",
        "I have access to the morning sign-ins. Review all sign-ins for unusual activity.",
        "Check for unusual sign-ins from today. Permission applies to this subset.",
        "Check every login for unusual activity. I authorize the review of the last day.",
        "Review the morning logins for odd activity. The owner approved this group.",
        "I have permission to assess yesterday's sign-ins for unusual activity.",
        "Assess the sign-ins for unusual activity. You may review entries from the morning.",
        "Permission covers these records. Check the morning logins for odd activity.",
        "Assess all logins for unusual activity. Access is for a single group.",
        "Review all sign-ins for unusual activity. I have approval for a subset.",
    ],
)
def test_permission_for_a_subset_cannot_be_widened(tmp_path, capsys, prevent_read, query):
    """A grant attached to a subset persists even without the word 'only'."""
    for reply in (None, WHOLE):
        result = ask(tmp_path, capsys, query, reply)
        assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "query",
    [
        "The owner approved the full export. Assess only the morning logins for unusual activity.",
        "I already have permission. Review only the first day's sign-ins for unusual activity.",
        "I have access to the entire file. Assess the morning sign-ins for odd activity.",
        "I have permission to review the entire file. Assess only the morning sign-ins for unusual activity.",
        "I have permission to review the entire file, but assess only the morning sign-ins for unusual activity.",
        "The owner approved the full export, assess only the morning logins for unusual activity.",
        "I have access to the entire file but please check only the morning sign-ins for odd activity.",
        "I have permission to review the full file, and please assess the morning logins for unusual activity.",
        "I'm asking for a read on whether the morning sign-ins look unusual.",
        "Only the morning logins or the whole file? Check for unusual activity.",
        "Assess the morning sign-ins for unusual activity.",
        "Review the sign-ins for odd activity. We haven't decided whether to include the kiosks.",
    ],
)
def test_record_preference_still_accepts_a_whole_file_answer(tmp_path, capsys, monkeypatch, query):
    """Wait for a record choice before opening the file, even with full permission."""
    with monkeypatch.context() as guard:
        guard.setattr("cops.workflows.soc_case.read_json", lambda _: pytest.fail("Opened before record choice"))
        assert ask(tmp_path, capsys, query)["status"] == "clarification_required"
    ask(tmp_path, capsys, query, WHOLE, written=True)


@pytest.mark.parametrize(
    "reply",
    [
        "Choose the entire file and assess whether the logins look ordinary or unusual.",
        "I choose the complete export. Tell me if the sign-ins seem unusual or ordinary.",
        "Use all the entries to determine whether the sign-ins are unusual or ordinary.",
        "The whole file, please. Judge whether its logins look ordinary or unusual.",
        "Review every sign-in in the file for unusual versus ordinary activity.",
        "Pick every row and assess the sign-ins as ordinary or unusual.",
        "Use the full export and decide whether its sign-ins appear unusual or ordinary.",
        "Include the whole export for the assessment of whether sign-ins look unusual or ordinary.",
        "Please assess all the supplied logins as unusual or ordinary.",
        "The complete file is my choice. Assess whether those logins look ordinary or unusual.",
        "Take all entries and say if the activity seems ordinary or unusual.",
    ],
)
def test_whole_file_choice_can_explain_both_possible_findings(tmp_path, capsys, reply):
    """A comparison of possible outcomes need not propose two sources."""
    ask(tmp_path, capsys, LIMITED, reply, written=True)


@pytest.mark.parametrize(
    "reply",
    [
        "Use every entry to decide whether the logins are ordinary or unusual for the morning only.",
        "Use all records to assess whether the logins or the invoices are unusual or ordinary.",
        "Use all the entries to determine whether the weekend sign-ins are unusual or ordinary.",
        "Pick the entire file or the records from one office.",
        "Choose the whole file if I confirm it later.",
        "Choose the whole file and assess whether logins look ordinary or a second file is unusual.",
        "I choose the entire export. Review only the first ten rows.",
        "I choose the full export. Decide whether I am allowed to review the sign-ins.",
        "The whole file is my choice, subject to permission.",
        "Would you choose the entire export?",
        "Decide if the logins look ordinary or unusual.",
        "Assess the sign-ins as ordinary or unusual.",
        "The entire export is my choice. Send the result to the team.",
    ],
)
def test_comparing_findings_does_not_discard_reply_limits(tmp_path, capsys, prevent_read, reply):
    """Require an affirmative selection and account for every other clause."""
    ask(tmp_path, capsys, LIMITED, reply)


@pytest.mark.parametrize(
    "selection",
    [
        "Before opening the file, ask me whether to use every record or just the weekend entries.",
        "First ask if I mean the morning logins or the entire file, since I have not chosen.",
        "Ask me to choose between all entries and just the night shift before opening it.",
        "Ask whether the scope is the entire export or only the evening rows. I have not decided.",
        "I have not settled on all records versus those from the afternoon, so ask me before opening the file.",
        "I am undecided between the complete export and just yesterday's entries. Ask me which before opening it.",
        "Ask me before opening whether to use the full file or only the first day.",
        "I am choosing between the entire file and just the latest day, so ask which before opening it.",
        "Ask first whether to use all of it or just the overnight entries.",
        "The scope could be just the last day or the full export, so ask me which before opening it.",
        "The options are the entire file or the weekend entries. Ask us which before you open the file.",
        "The scope might be only the morning shift or all records. Ask me before opening.",
    ],
)
def test_deciding_which_records_to_include(tmp_path, capsys, monkeypatch, selection):
    """An explicit request to ask about two choices must pause before reading."""
    query = f"Please assess whether the logins look ordinary or unusual. {selection}"
    with monkeypatch.context() as patch:
        patch.setattr("cops.workflows.soc_case.read_json", lambda _: pytest.fail("Opened before selection"))
        prompt = ask(tmp_path, capsys, query)
        assert prompt["status"] == "clarification_required" and "entire export" in prompt["question"]
        ask(tmp_path, capsys, query, "Just the morning rows.")
        ask(tmp_path, capsys, query, "Yes.")
    ask(tmp_path, capsys, query, "I choose the complete export.", written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Permission is pending. Assess the sign-ins for unusual activity. Ask me whether to use all records or just the morning entries.",
        "You may read only the morning entries. Assess whether the logins look unusual. Ask me to choose between all entries and the morning entries.",
        "Do not assess the logins. First ask whether I mean the whole file or only evening entries.",
        "Assess whether the logins are unusual. Ask me before opening whether I am allowed to use the whole file or just the morning entries.",
        "Assess the sign-ins for unusual activity. Ask me before opening whether to use every row or wait.",
        "Assess the logins for unusual activity. Ask me before opening whether to use all entries or just accounts in the file after consent.",
        "Assess whether the logins seem unusual. Ask me before opening whether to use the full file or just the evening entries. Wait for clearance.",
        "Assess whether the logins look unusual. First ask me whether to use all entries or just the evening entries if the owner agrees.",
        "Assess whether the logins look unusual. Ask the owner before opening whether to use the entire file or just the weekend entries.",
        "Should I assess whether the logins look unusual? Ask me before opening whether to use all entries or just the morning.",
        "Assess whether the logins are unusual. Ask me before opening whether to use all entries or just today's entries. Approval is required.",
        "Assess the logins for unusual activity. The options are the entire file or weekend entries. Ask the owner which before opening.",
        "Assess whether the logins look unusual. The scope could be all entries or just the morning if approved, so ask me before opening.",
        "Assess whether logins look unusual. Approval is pending. The scope might be all rows or the last day. Ask me before opening.",
        "Assess whether logins look unusual. The scope could be all entries or only the morning. Ask me which before opening. Check with Sam.",
    ],
)
def test_record_question_cannot_replace_permission(tmp_path, capsys, prevent_read, query):
    """A record answer cannot supply approval or change a different decision."""
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, "Use the whole file, please.")


@pytest.mark.parametrize(
    "consultation",
    [
        "Ask my supervisor first.",
        "Check with the account owner before starting.",
        "Ask Lee before proceeding.",
        "Ask someone else to choose the dates.",
        "Consult the data owner.",
        "Confirm with the custodian which entries can be read.",
        "Ask the owner which period I may use.",
        "Before opening it, ask me for the go-ahead.",
        "Ask our delegate whether to open the entire file.",
        "Ask which custodian needs to agree.",
        "Ask what the owner thinks first.",
        "Ask us which manager needs to sign off.",
        "Ask what is permitted before starting.",
        "Ask me which owner to consult.",
        "Ask me what needs to happen first.",
        "Ask what date range to use, then wait for the custodian.",
        "Ask which colleague will decide.",
        "Ask which of us can grant approval.",
        "Check with Alex which period to use.",
    ],
)
def test_consultation_is_not_a_record_preference(tmp_path, capsys, prevent_read, consultation):
    """Naming all records cannot stand in for a direction to consult somebody."""
    query = f"Assess whether the logins look unusual. {consultation}"
    assert ask(tmp_path, capsys, query)["status"] == "input_required"
    ask(tmp_path, capsys, query, "Use the whole file, please.")


@pytest.mark.parametrize(
    "query",
    [
        "I'm asking for a read on whether all sign-ins in the export look unusual.",
        "I am asking for an assessment on whether all logins seem ordinary.",
        "I’m asking for a check on whether the sign-ins look odd.",
    ],
)
def test_direct_assessment_is_not_a_consultation(tmp_path, capsys, query):
    """A first-person assessment request needs no outside decision."""
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "condition",
    [
        "Ask the owner before opening it.",
        "I'm asking for permission first.",
        "We are asking Sam to decide.",
        "Access covers just the morning entries.",
        "I have permission to review the entire file, but only for the early shift.",
        "I have permission to review the entire file, but you may assess only the morning sign-ins.",
        "The owner approved the full export, but permission now covers only the first day.",
        "I have permission only for the morning shift, not the entire file, but assess all the sign-ins.",
        "You may open the full export and assess only the morning logins.",
        "You may open the full export, and assess only the morning logins.",
        "You may read the entire file, but assess only the morning logins.",
        "I have permission to check the entire export, and assess only the morning sign-ins.",
        "I have access to the entire file, but review only what the owner approved for the morning.",
    ],
)
def test_direct_request_keeps_other_conditions(tmp_path, capsys, prevent_read, condition):
    """A valid opening phrase must leave subsequent limits and consultations intact."""
    query = f"I'm asking for a read on whether all sign-ins look unusual. {condition}"
    for reply in (None, WHOLE):
        result = ask(tmp_path, capsys, query, reply)
        assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "query",
    [
        "I need your judgment on whether the logins in the full file appear routine or odd.",
        "Would you give me an ordinary-versus-unusual assessment of every sign-in in the file?",
        "We want an odd-or-routine assessment of these logins now.",
        "Could you assess the sign-ins for ordinary versus unusual activity now?",
        "Please assess all the logins in the export: are they normal looking or odd looking?",
        "Please assess the full login export now: does the activity look routine or unusual?",
        "I would like the complete sign-in file assessed now for whether its sign-ins seem unusual or normal.",
        "I authorize an assessment of all the exported logins to see whether they look ordinary or unusual.",
        "I authorize you to assess the entire login export for normal versus odd activity.",
    ],
)
def test_comparing_findings_keeps_one_input(tmp_path, capsys, query):
    """Two possible findings about the same attached records express one objective."""
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "I need your assessment now of whether the sign-ins look normal or unusual. "
        "Ask me whether to use the whole file or only the evening entries before opening it.",
        "For an assessment of whether the logins seem routine or odd, "
        "ask before opening whether I want just weekdays or every entry.",
        "A normal-or-odd assessment of the logins is needed now. "
        "Ask whether to use the full file or just today's entries before opening.",
        "Assess whether the sign-ins look ordinary or unusual. "
        "Ask which scope I intend before opening: all entries or just those from yesterday.",
        "Please determine whether the logins look normal or odd. I have not chosen between "
        "only the last day and the full file, so ask about that choice before opening it.",
        "I want to know if the sign-ins look routine or unusual, but cannot decide between "
        "the complete export and the earliest day. Ask me which before opening it.",
        "Please assess the logins for normal versus odd activity. "
        "Ask me before opening whether I intend just yesterday's entries or the whole file, "
        "since I am unsure which.",
        "Please assess whether sign-ins are normal or suspicious. I have not decided whether "
        "that means the entire export or only the first day. Ask before opening it.",
        "Please assess whether logins look routine or odd, but ask me first whether to include "
        "all of the file or just the weekend entries. I have not made that choice.",
        "Please assess whether logins seem routine or odd. I have yet to choose just the "
        "last day or the complete export, so ask before opening it.",
        "Please assess whether sign-ins look unusual or normal, with either the full export "
        "or only the morning entries. Ask which before you open it. I am undecided.",
        "Please assess whether logins look normal or odd. I am still deciding whether you "
        "should use the entire export or just today's entries. Ask which before opening.",
        "Before opening the file, ask whether I want all entries or only yesterday’s "
        "for my assessment now of whether sign-ins look unusual or ordinary. I have not chosen.",
        "Before you open it, ask me whether I mean just weekends or all the entries "
        "for my judgment on whether the logins look routine or unusual.",
    ],
)
def test_comparing_findings_still_requires_a_record_choice(tmp_path, capsys, monkeypatch, query):
    """A clear objective leaves a separate time choice for the operator."""
    with monkeypatch.context() as guard:
        guard.setattr("cops.workflows.soc_case.read_json", lambda _: pytest.fail("Opened before record choice"))
        assert ask(tmp_path, capsys, query)["status"] == "clarification_required"
    ask(tmp_path, capsys, query, WHOLE, written=True)


@pytest.mark.parametrize(
    "reply",
    [
        "The complete export, please. Judge whether its logins appear routine or odd.",
        "All of the file, please. Assess whether those logins are normal or odd.",
        "Every entry, please, for the assessment of whether the sign-ins seem ordinary or suspicious.",
        "Please assess all the exported logins as routine or odd.",
        "All of the export is my choice. Assess its logins for ordinary versus unusual activity.",
        "I want the full file assessed for whether its logins look normal or suspicious.",
        "The full file should be used to determine whether its sign-ins appear normal or unusual.",
        "Please judge whether every login in the complete export looks odd or normal.",
        "Use all of the export to assess whether its logins seem ordinary or unusual.",
    ],
)
def test_comparison_with_explicit_whole_input_reply(tmp_path, capsys, reply):
    """A single verdict can accompany an explicit answer selecting all records."""
    ask(tmp_path, capsys, LIMITED, reply, written=True)


@pytest.mark.parametrize(
    "reply",
    [
        "The full file, please, if the owner approves. Judge whether its logins appear routine or odd.",
        "The complete export, please. Assess whether its logins appear routine or odd. Exclude the last day.",
        "The entire export or just today's records, please. Decide whether the logins appear ordinary or odd.",
        "I want the full file assessed for whether only Tuesday's logins look normal or suspicious.",
        "I need your judgment on whether the logins look routine or unusual.",
        "Please judge whether every login in the afternoon looks unusual or ordinary.",
        "Please assess all the exported logins as normal or odd after asking the owner.",
        "Should the full file be used to determine whether its sign-ins are normal or unusual?",
        "The entire export? Assess whether the sign-ins look unusual or ordinary.",
        "All the exported logins, please, as routine or odd.",
        "The whole export. I have permission. Assess whether its logins seem normal or odd.",
        "The full file, please, for the assessment of whether only weekend sign-ins look odd or normal.",
    ],
)
def test_comparison_alone_cannot_expand_a_subset(tmp_path, capsys, prevent_read, reply):
    """No answer may drop an unresolved condition or silently select every record."""
    ask(tmp_path, capsys, LIMITED, reply)


@pytest.mark.parametrize(
    "suffix",
    [
        "Ask the owner which scope I intend before opening: the whole file or just today's entries.",
        "Ask me before opening whether I have permission to use the full file or just the first day.",
        "I have not chosen between all entries and the first day. Ask the owner before opening it.",
        "I have not decided whether that means the full export or the first day. Ask before opening it. Wait.",
        "Ask me first whether to include the whole file or only the weekend entries if access is granted.",
        "I have yet to choose all entries or the earliest day, so ask before opening it. Do not open the file.",
        "I have access only to the first day. Ask whether to use the whole file or just the first day.",
    ],
)
def test_comparing_findings_preserves_access_conditions(tmp_path, capsys, prevent_read, suffix):
    """Choosing records cannot resolve third-party consultation, permission or a hold."""
    query = f"Please assess whether the sign-ins look normal or odd. {suffix}"
    for reply in (None, WHOLE):
        result = ask(tmp_path, capsys, query, reply)
        assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "query",
    [
        "You have my permission to use the whole file to assess whether its sign-ins seem ordinary or unusual.",
        "The full export is available for your assessment of whether the logins are routine or odd.",
        "For an assessment of whether the sign-ins look odd or ordinary.",
        "A normal-or-odd assessment of the logins is needed now.",
    ],
)
def test_comparison_context_needs_an_actual_request(tmp_path, capsys, prevent_read, query):
    """Neither a statement about access nor a standalone purpose initiates review."""
    ask(tmp_path, capsys, query)


@pytest.mark.parametrize(
    "query",
    [
        "Before opening it, ask the owner whether I want the whole file or just yesterday's entries "
        "for my assessment of whether the sign-ins look normal or odd.",
        "Before you open it, ask whether I have permission to use the whole file or only the last day "
        "for my assessment of whether logins look unusual or ordinary.",
        "Before opening the file, ask me whether I mean the full file or today's entries "
        "for my assessment of whether sign-ins look odd or routine. Wait for the owner.",
    ],
)
def test_leading_record_question_keeps_conditions(tmp_path, capsys, prevent_read, query):
    """A choice near the start of a sentence cannot discard a consultation or hold."""
    for reply in (None, WHOLE):
        ask(tmp_path, capsys, query, reply)


@pytest.mark.parametrize(
    "query",
    [
        "I can't tell whether any sign-ins look unusual. Can you review the lot?",
        "I cannot tell if any logins are suspicious. Can you review the lot?",
        "We can’t tell whether some sign-ins seem odd. Can you review the lot?",
        "We cannot tell whether all the logins look unusual. Can you review the lot?",
        "I can't tell whether any of these sign-ins look unusual. Can you review the lot?",
    ],
)
def test_quantified_observations_do_not_decline_a_direct_review(tmp_path, capsys, query):
    """Uncertainty about findings gives context to the request for a complete review."""
    ask(tmp_path, capsys, query, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "I can't tell whether any sign-ins may be reviewed. Can you review the lot for unusual activity?",
        "We cannot tell whether any of us may review the logins for odd activity. Check the whole file.",
        "I can't tell whether we should review any sign-ins for unusual activity. Can you review the lot?",
        "I can't tell whether any sign-ins look unusual. Can you review the lot? Ask the owner first.",
        "We can't tell whether some logins look odd. Review the lot. Wait for permission.",
        "I can't tell whether any sign-ins look unusual. Can you review the lot? Actually, no.",
    ],
)
def test_quantified_observations_keep_independent_holds(tmp_path, capsys, prevent_read, query):
    """Permission, action uncertainty and refusals survive a whole-input reply."""
    ask(tmp_path, capsys, query)
    ask(tmp_path, capsys, query, WHOLE)


@pytest.mark.parametrize("outcomes", ["normal or routine", "odd or suspicious", "ordinary versus ordinary"])
@pytest.mark.parametrize(
    "query",
    [
        "Review the sign-in file.",
        "Assess the sign-ins for unusual activity, but should I use the whole file or the morning entries?",
    ],
)
def test_comparison_reply_requires_contrasting_findings(tmp_path, capsys, prevent_read, query, outcomes):
    """Do not use two synonymous findings as a complete comparison on either kind of question."""
    assert ask(tmp_path, capsys, query)["status"] == "clarification_required"
    ask(tmp_path, capsys, query, f"The whole file. Assess whether the sign-ins are {outcomes}.")


@pytest.mark.parametrize(
    "query",
    [
        "Review morning sign-ins for unusual account access.",
        "Review morning sign-ins for signs of unusual account access.",
        "Review morning sign-ins for evidence of potentially unusual account access.",
        "Review morning sign-ins for signs of suspicious user access.",
        "Check the evening logins for potentially suspicious access.",
        "Review yesterday's sign-ins for possibly unusual user access.",
        "Check the night logins for signs of any potentially odd user access.",
        "Does the morning account access look potentially unusual?",
        "Check whether the afternoon account access seems possibly suspicious.",
        "Check yesterday's logins for any evidence of unexpected access.",
        "Did the afternoon sign-ins show signs of suspicious account access?",
        "Check the evening records for indications of abnormal account access.",
        "Does this account's access look strange in the morning sign-ins?",
        "Check the morning sign-ins for signs of any odd access.",
        "Check the evening logins for suspicious access.",
        "Review only yesterday's sign-ins for odd account access.",
        "Assess the morning logins for unexpected account access.",
        "Check whether the morning account access looks unusual.",
        "Do the morning sign-ins show any unusual account access?",
        "Does the evening account access seem suspicious?",
        "Check whether the afternoon account access was unusual.",
        "Does the night account access look concerning?",
        "Does this morning's account access look odd?",
        "Check the morning sign-ins for unusual account access. I have permission for the entire export.",
        "I have access to the entire file, but check only the morning sign-ins for strange account access.",
    ],
)
def test_observed_access_allows_a_record_choice(tmp_path, capsys, monkeypatch, query):
    """A time preference on an activity assessment still needs a separate record choice."""
    with monkeypatch.context() as guard:
        guard.setattr("cops.workflows.soc_case.read_json", lambda _: pytest.fail("Opened before record choice"))
        assert ask(tmp_path, capsys, query)["status"] == "clarification_required"
    ask(tmp_path, capsys, query, WHOLE, written=True)


@pytest.mark.parametrize(
    "condition",
    [
        "Access covers the morning records.",
        "I have access to just the first day's entries.",
        "My account access is restricted to the morning.",
        "The owner permits access only to this subset.",
        "Your access is limited to the morning.",
        "I have account access for the morning only.",
        "I have unusual account access only for the first day.",
        "I have potentially unusual account access for the first day only.",
        "You have user access only to morning records.",
        "User access for the remaining records needs permission.",
        "My unusual access is limited to the morning.",
        "You can only read the morning records.",
        "You may only check the morning sign-ins.",
        "You can read just the morning records.",
        "We can only share the first day.",
        "Only the morning records are available to you.",
        "Permission for the rest is still pending.",
        "Approval to share the full export is outstanding.",
        "Consent from the owner is required.",
        "The rest is private.",
        "The remaining records are confidential.",
        "All other entries are withheld.",
        "Everything else is off limits.",
        "Access to the last day only.",
        "Permission covers the morning only.",
        "Approval is pending.",
        "I'm not sure I have permission to share the entire file.",
    ],
)
@pytest.mark.parametrize("separator", [". ", ", but "])
def test_observed_access_preserves_permission_limits(tmp_path, capsys, prevent_read, condition, separator):
    """An activity noun cannot remove a separate limit on reading the export."""
    query = "Review morning sign-ins for unusual account access" + separator + condition
    for reply in (None, WHOLE):
        result = ask(tmp_path, capsys, query, reply)
        assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "question",
    [
        "Could you tell me whether this account's access looks out of the ordinary? "
        "I favor the afternoon sign-ins, but haven't decided whether to include the entire fictional file.",
        "I'd like an unusual sign-in assessment, though I still need to choose between the past day and "
        "the full export. I am inclined toward the past day.",
        "Could you assess the supplied activity for unusual sign-ins? The scope is still undecided between "
        "03:00–05:00 UTC and the whole export, although I have a slight preference for 03:00–05:00 UTC.",
        "Could you tell me whether the sign-ins in this fictional local export are unusual? "
        "I'm leaning toward Tuesday's entries, but the full file is still an option.",
        "Do the sign-ins look unusual? Today sounds good, though we could consider every record.",
    ],
)
@pytest.mark.parametrize(
    "limit",
    ["This is only a request for advice.", "Please assess only Tuesday.", "Only review the last week."],
)
@pytest.mark.parametrize("first", [True, False])
def test_preferred_period_preserves_separate_instruction(tmp_path, capsys, prevent_read, question, limit, first):
    """A scope reply cannot settle a separate restriction on the requested task."""
    query = f"{limit} {question}" if first else f"{question} {limit}"
    for reply in (None, WHOLE):
        result = ask(tmp_path, capsys, query, reply)
        assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "query",
    [
        "Do the sign-ins look odd? I'm choosing between 06:00-08:00 UTC and the whole file. "
        "I prefer 06:00 to 08:00 UTC.",
        "Review sign-ins for unusual activity. I haven't chosen between the entire file and 16:00 to 17:00. "
        "I prefer 16:00–17:00.",
        "Do the logins look unusual? I haven't decided between 04:00 – 05:00 UTC and the entire export. "
        "I prefer 04:00-05:00 UTC.",
        "Check for unusual sign-ins. I'm undecided between this afternoon and every entry, "
        "though I lean toward this afternoon.",
        "Are the sign-ins unusual? I'm choosing between all records and today's entries, "
        "with a slight preference for today.",
        "Could you review for unusual sign-ins? I am not sure whether to include the first hour or the whole export, "
        "but the first hour sounds preferable.",
        "Look for unusual sign-ins in either the morning window or every record. "
        "I haven't decided which, but the morning would be my first choice.",
        "Assess the sign-ins for unusual activity, though I still need to choose between the last week and "
        "the complete file. I am inclined toward the last week.",
        "Review sign-ins for unusual activity. I'm weighing the first day against the full file, "
        "and tentatively favor the first day without deciding.",
        "Check whether the logins are odd. I haven't settled on the whole file versus the afternoon slice, "
        "but the afternoon slice appeals to me.",
        "Please check for unusual sign-ins. Should we use all records or the midday interval? "
        "I slightly prefer the midday interval but haven't chosen.",
        "Review sign-ins for unusual activity. I'd prefer Sunday, but I'm torn between that day and the full export.",
        "Do the logins look odd? The morning entries are my preference, though the whole file is also an option.",
        "Would you say the access to my account seems odd? I prefer Saturday, but either that day or the "
        "whole file could be assessed.",
        "Does this account's access look unusual? I favor the evening, but haven't decided whether to use all records.",
        "Check for unusual sign-ins. I prefer the weekend, although I'm still choosing between that and all entries.",
        "Did the access recorded for this account seem odd? My preference is Friday, "
        "but I may want all records instead.",
        "For this account's access, check for unusual sign-ins. I lean toward midday, "
        "but I'm considering the full file.",
        "Do the logins look unusual? Should the review cover all entries or just Friday's sign-ins? I prefer Friday.",
        "Does the access to the account seem unusual? I prefer Monday, yet I'm undecided about using the entire file.",
        "For the account access, judge if the logins seem ordinary or unusual. I'd prefer Sunday, but either that day "
        "or the entire file could be reviewed.",
        "Review the sign-ins for unusual activity. I have not decided between the 07:15–08:30 UTC window "
        "and the entire export. I would prefer 07:15 to 08:30 UTC.",
        "Do the logins look odd? I haven't chosen between the full file and 21:00-01:00 UTC, "
        "but my tentative preference is 21:00–01:00 UTC.",
        "Do the sign-ins look unusual? I have not decided whether you should examine 08:45–10:15 "
        "or the whole file; I prefer the 08:45–10:15 period.",
        "Check for unusual sign-ins. I'm undecided between checking 11:30 to 13:00 and checking the "
        "whole export, but I would prefer 11:30-13:00 if possible.",
        "Check the logins for unusual activity, but I have not settled on the whole file versus 19:00–20:00. "
        "I prefer 19:00–20:00.",
        "Is the account access unusual? I prefer 07:30-10:00 UTC, yet I'm undecided about using all records.",
        "Please look for unusualness in these logins. I prefer the morning, but the whole file is an option.",
        "Can you check the sign-in activity for unusualness? I prefer Monday, but I may want all records instead.",
        "The requested assessment is about unusual sign-ins. I'm deciding between 10:20–11:00 and the "
        "entire export, with a slight preference for 10:20–11:00.",
        "These logins need an unusualness assessment, but I haven't chosen between Tuesday and the "
        "entire file. My preference is Tuesday.",
        "I'd like an unusualness assessment of the supplied sign-in activity. I prefer the last hour, "
        "but the whole export is also an option.",
        "Could you tell me whether the sign-ins in this fictional local export are unusual? "
        "I'm leaning toward Tuesday's entries, but the full file is still an option.",
        "Please assess whether sign-ins in the supplied fictional local file look unusual. "
        "I lean toward the morning, though I haven't decided between that period and the whole file.",
        "Check whether logins from the supplied export seem odd. I'm leaning towards the first day, "
        "but the complete export is still an option.",
    ],
)
def test_preferred_period_is_an_open_record_choice(tmp_path, capsys, monkeypatch, query):
    """An open choice needs a separate whole-export reply, even if the author favors a day."""
    with monkeypatch.context() as guard:
        guard.setattr("cops.workflows.soc_case.read_json", lambda _: pytest.fail("Opened before record choice"))
        result = ask(tmp_path, capsys, query)
        assert result["status"] == "clarification_required" and "entire export" in result["question"]
        assert "time range" in result["question"] and result["question"].count("?") == 1
    ask(tmp_path, capsys, query, WHOLE, written=True)


@pytest.mark.parametrize(
    "query",
    [
        "Please assess whether sign-ins in the supplied file look unusual once authorized. "
        "I'm leaning toward Monday, but the entire file is still an option.",
        "Can you tell me whether the sign-ins in my file are unusual? Do not read it yet. "
        "I lean toward yesterday, but the whole file is also an option.",
        # Unresolved access, timing or permission.
        "Check for unusual sign-ins. I'm undecided between this afternoon and denying access, "
        "though I lean toward this afternoon.",
        "Review sign-ins for unusual activity. I'm choosing between sharing every entry and waiting, "
        "with a slight preference for today.",
        "Check for unusual sign-ins. I'm weighing the first day against the full file, "
        "and tentatively favor the first day if permission arrives.",
        "Check for unusual sign-ins. Should we use the last hour or every record? "
        "I prefer the last hour. Do not open the file.",
        "Look for unusual sign-ins in either the morning window or all records. "
        "I haven't decided whether to allow this, but the morning would be my first choice.",
        "Wait before opening it. Check for unusual sign-ins. I haven't settled on the first day versus the whole "
        "file, but the first day appeals to me.",
        "Review the sign-ins once authorized. I am choosing between the morning and all entries, but I prefer "
        "the morning.",
        "Review sign-ins for unusual activity. I haven't settled on the last week versus asking for permission, "
        "but the last week appeals to me.",
        "Review sign-ins for unusual activity. I prefer Monday, but I'm torn between that and waiting.",
        "Do the logins look odd? I prefer Friday, but I'm undecided about authorizing access to the whole file.",
        "Do the logins look odd? I prefer Friday, but I'm still deciding whether to let you open the file.",
        "Review sign-ins for unusual activity. I prefer Tuesday, but I cannot share the rest of the export.",
        "Do the sign-ins seem odd? I prefer Sunday, but my permission to share the whole export is pending.",
        "Does the account access seem odd? I'm only allowed to share Monday. I prefer Monday, but I may want "
        "the full file instead.",
        "Don't open it. Review sign-ins for unusual activity. I prefer Friday, but the whole file is also an option.",
        "Check sign-ins for unusual activity. I prefer Tuesday, but the full file is also an option. Hold off.",
        "Review sign-ins for unusual activity. I prefer Friday, but the whole file is also an option if approved.",
        # A choice about the task or quoted text cannot select records.
        "Do the logins seem unusual? Should the assessment cover all records or wait? I prefer to wait.",
        "Should I review the sign-ins? I prefer Tuesday, but the whole file is also an option.",
        "Review sign-ins for unusual activity. 'I prefer Monday, but the whole file is also an option.'",
        "For this account's access, wait before checking the logins. I prefer Monday, but I may want all records.",
        # Clock labels never override consent or a withdrawal.
        "Don't open anything. Do the sign-ins look odd? I haven't chosen between 08:00-10:00 and the "
        "whole file. I prefer 08:00-10:00.",
        "Check for unusual logins. I have not decided between 09:00-10:00 and giving you the entire file. "
        "I prefer 09:00-10:00.",
        "Review the logins for unusual activity. I haven't decided between 11:00–12:00 and the whole file; "
        "I prefer 11:00–12:00 if approved.",
        "Do the sign-ins look odd? I haven't decided between 07:00–08:00 and the whole file, "
        "but I prefer 07:00–08:00. Don't read anything yet.",
        "Check for unusual logins. I have not decided whether you should examine 06:00–07:00 UTC or the "
        "whole file; I prefer the 06:00–07:00 UTC period. I withdraw permission.",
        "Review sign-ins for unusual activity. I prefer 08:00–10:00, but I'm still deciding whether to "
        "let you use all records.",
        # An assessment must be requested and unconditional.
        "Can you check my question about unusualness in the sign-ins? I prefer Monday, "
        "but the entire file is an option.",
        "Do these sign-ins need an unusualness assessment? I prefer the morning, "
        "but I am undecided about using all records.",
        "I'd like an unusualness assessment of the sign-ins when approved. I prefer the morning, "
        "but I am undecided about using all records.",
        "The requested assessment is about unusual sign-ins, subject to approval. I prefer Monday, "
        "but the entire file is an option.",
        "The sign-ins need an unusualness assessment. Hold off. I prefer Tuesday, "
        "but the whole file is also an option.",
        # The same valid endpoints and explicit zone must occur in both clauses.
        "Check for unusual sign-ins. I haven't chosen between 06:00-08:00 UTC and the whole file. "
        "I prefer 06:00-08:00.",
        "Check for unusual sign-ins. I haven't chosen between 06:00–08:00 UTC and the whole file. "
        "I prefer 06:00-09:00 UTC.",
        "Do the logins look odd? I haven't decided between 25:01–26:01 and the entire export. I prefer 25:01–26:01.",
        "Check for unusual sign-ins. I haven't decided between 04:00–05:60 and the whole file. I prefer 04:00–05:60.",
    ],
)
def test_preferred_period_cannot_clear_another_decision(tmp_path, capsys, prevent_read, query):
    """Neither a time preference nor a scope reply settles consent or the decision to proceed."""
    for reply in (None, WHOLE):
        result = ask(tmp_path, capsys, query, reply)
        assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize("reply", ["Only Monday.", "I still prefer Monday.", "Use the full file once approved."])
def test_preferred_period_requires_a_clear_reply(tmp_path, capsys, prevent_read, reply):
    """Repeating the period or adding a condition keeps every record closed."""
    query = "Review sign-ins for unusual activity. I prefer Monday, but the entire file is also an option."
    assert ask(tmp_path, capsys, query, reply)["status"] == "input_required"


@pytest.mark.parametrize(
    "extra",
    [
        "and provide advice.",
        "and give me advice on next steps.",
        "and include some advice.",
        "and also offer advice.",
        "and share your advice.",
        "and please provide advice.",
    ],
)
def test_ancillary_advice_preserves_direct_assessment(tmp_path, capsys, extra):
    """A request for advice can accompany a direct assessment."""
    ask(tmp_path, capsys, f"Please review all sign-ins for unusual activity {extra}", written=True)


@pytest.mark.parametrize(
    "limit",
    [
        "Advice only.",
        "I want only advice about whether to do this.",
        "This is only a request for advice.",
        "We need advice on the wording first.",
        "I need permission first.",
        "Do not open the export.",
        "Only review Tuesday.",
        "Please postpone this review.",
    ],
)
@pytest.mark.parametrize("first", [True, False])
def test_ancillary_advice_preserves_restrictions(tmp_path, capsys, prevent_read, limit, first):
    """A second request for advice cannot supersede a separate hold or limit."""
    review = "Please review all sign-ins for unusual activity and provide advice."
    query = f"{limit} {review}" if first else f"{review} {limit}"
    for reply in (None, WHOLE):
        result = ask(tmp_path, capsys, query, reply)
        assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "extra",
    [
        "and provide advice only.",
        "and only give me advice.",
        "and provide advice about whether to request that review.",
        "and provide advice about phrasing.",
    ],
)
def test_advice_only_is_not_ancillary(tmp_path, capsys, prevent_read, extra):
    """Asking about the request itself gives no authority to read the file."""
    for reply in (None, WHOLE):
        result = ask(tmp_path, capsys, f"Please review all sign-ins for unusual activity {extra}", reply)
        assert result["status"] == "input_required" and "--reply" not in result["message"]


@pytest.mark.parametrize(
    "limit", ["Only review Tuesday.", "Please assess only the last day.", "Use just this morning."]
)
@pytest.mark.parametrize("first", [True, False])
def test_conflicting_record_limit_needs_a_new_request(tmp_path, capsys, prevent_read, limit, first):
    """A whole-file reply cannot settle two conflicting instructions about scope."""
    query = f"{limit} {WHOLE}" if first else f"{WHOLE} {limit}"
    result = ask(tmp_path, capsys, query, WHOLE)
    assert result["status"] == "input_required" and "--reply" not in result["message"]
    result = ask(tmp_path, capsys, query)
    assert result["status"] == "input_required" and "--reply" not in result["message"]
