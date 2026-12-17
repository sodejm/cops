"""Exercise independent topic and outcome clues for offline routing."""

import pytest

from cops.routing import route_request


@pytest.mark.parametrize(
    ("question", "owner"),
    [
        ("Review my Microsoft Sentinel rule. I cannot recall what this operator does.", "sentinel-kql-engineer"),
        ("Review my Microsoft Sentinel rule. I can't remember which operator it uses.", "sentinel-kql-engineer"),
        ("Review my Microsoft Sentinel rule using the recorded logs.", "sentinel-kql-engineer"),
        ("Review the recorded authentication records for suspicious activity.", "soc-analyst"),
        ("What should be recorded in the application logs?", "logging-architect"),
        ("How should authentication records be recorded?", "logging-architect"),
        ("The export shows a login after a string of failures. Does that look suspicious?", "soc-analyst"),
        ("I have several alerts from the same account. Can you tell if they belong to one case?", "soc-analyst"),
        ("Our team declared an incident. Who should we notify and when do we escalate?", "incident-responder"),
        (
            "For this data breach, outline the first steps and responsibilities for our response team.",
            "incident-responder",
        ),
        ("In Sentinel, could you draft a query to group the supplied events by day?", "sentinel-kql-engineer"),
        ("How do I express a count by account in KQL for our workbook?", "sentinel-kql-engineer"),
        ("We changed the role assignments. Does anyone still have access they no longer need?", "identity-specialist"),
        ("Which permissions would a contractor inherit from these group memberships?", "identity-specialist"),
        ("We're adding audit events to the app. Which fields should we keep?", "logging-architect"),
        ("Which application events should we capture to trace an order across services?", "logging-architect"),
        ("Here are two alert rules and labeled cases. Which version catches more cases?", "detection-engineer"),
        ("Our detection misses a few samples. Can you assess the coverage and false positives?", "detection-engineer"),
        ("We have approval records. Are they enough to satisfy the audit control?", "compliance-auditor"),
        ("Which controls lack evidence in this review packet?", "compliance-auditor"),
    ],
)
def test_topic_and_requested_outcome_agree(question: str, owner: str) -> None:
    """Require an affirmative request with an outcome owned by the same specialist."""
    decision = route_request(question)
    assert decision.status == "routed"
    assert decision.primary_profile and decision.primary_profile.id == "cops-" + owner
    assert not decision.interactive_authorization_required
    if owner in {"incident-responder", "identity-specialist"}:
        assert decision.triad_plan is not None


@pytest.mark.parametrize(
    "question",
    [
        "I have a file about logins from a different country. Help?",
        "A colleague wants to know if the login is suspicious. I'm only sharing the background.",
        "Do not assess whether this login is suspicious.",
        "What if we needed to decide whether these alerts are related?",
        "Here is a sample incident report. It mentions notifications and escalation.",
        "A party invitation lists the response team. Who do I notify?",
        "My notes mention writing a query in Sentinel. What is a workbook?",
        "Can you explain the title 'write a KQL query'?",
        "We could draft a Sentinel query or assess the alert rule's precision. Where to start?",
        "Review this list of conference attendees. Who is entitled to a refund?",
        "I want to design the checkout page. Which fields do we need?",
        "Which fields should we include in the new app's address form?",
        "An invoice has a field called audit. Which date should I enter?",
        "Please copy this sentence verbatim. Which controls lack evidence in this packet?",
        "I have a detection dashboard. Show me how to resize a column.",
        "We haven't decided whether to test the rule for false positives.",
        "Is our logging design or the rule coverage the higher priority?",
        "No need to compare those role assignments. I just want to discuss the schedule.",
        "Can you look at my problem with the account?",
        "I need help with a presentation about logging and access.",
    ],
)
def test_topic_or_goal_alone_is_insufficient(question: str) -> None:
    """A description, a declined goal or a competing task cannot stand in for a request."""
    decision = route_request(question)
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None


@pytest.mark.parametrize(
    "text",
    [
        "These alerts are related. Can you help me reschedule our meeting?",
        "We have rules for coverage at work. What are the opening hours?",
        "We have suspicious alerts and permission records. I don't know which report I need.",
        "I need you to discuss the phrase 'evaluate false positives in these alert rules'.",
        "I don't need a response plan. Which participants were present for the incident?",
        "What does the incident escalation term mean?",
        "We keep logging fields for internal use. Could you put these notes in alphabetical order?",
        "Does this sign-in evidence show anything unusual?",
        "My sign-in file says the event was unusual. Can we postpone the review?",
        "The checklist calls for incident escalation. Can you proofread the paragraph?",
        "Can you check if our logging plan or evidence for our controls is the priority?",
        "Please don't outline who to notify during this incident.",
        "What if some of these group permissions were excessive?",
        "Could you tell me which events to capture in the athletics application form?",
        "We have a list of permissions. Could you check the schedule for the scope meeting?",
        "We have a list of grant applicants. How should we design our application form?",
        "I just want to explain why the sign-in looked suspicious to our team.",
    ],
)
def test_an_unrelated_question_cannot_activate_the_background(text: str) -> None:
    """Signal words in a statement cannot answer an unrelated or deferred question."""
    decision = route_request(text)
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None


@pytest.mark.parametrize(
    ("text", "owner"),
    [
        ("These login attempts have a common identifier. Do the records corroborate one another?", "soc-analyst"),
        ("Can you judge the severity of these sample alerts?", "soc-analyst"),
        ("For this incident tabletop, draft a communication timeline for the responders.", "incident-responder"),
        ("Which decisions should we rehearse during our incident drill?", "incident-responder"),
        ("How would you convert this report into Kusto for the test workbook?", "sentinel-kql-engineer"),
        ("We need a KQL query for weekly totals by department.", "sentinel-kql-engineer"),
        ("Which access grants go beyond those required for this role?", "identity-specialist"),
        ("How would I calculate effective permissions from this membership list?", "identity-specialist"),
        ("How should logs flow to our central store for these services?", "logging-architect"),
        ("Suggest a retention period for our application's audit events.", "logging-architect"),
        ("Can you calculate precision and recall from the confusion matrix for our alerts?", "detection-engineer"),
        ("Here's the rule behind this alert. Which negative cases should we test?", "detection-engineer"),
        (
            "Do the records in this audit packet support the claim that approvals were independent?",
            "compliance-auditor",
        ),
        ("Compare the artifacts to our stated controls and identify unsupported claims.", "compliance-auditor"),
    ],
)
def test_outcome_with_indirect_or_cross_sentence_topic(text: str, owner: str) -> None:
    """Context may supply the topic when the instruction supplies the objective."""
    decision = route_request(text)
    assert decision.primary_profile and decision.primary_profile.id == "cops-" + owner


@pytest.mark.parametrize(
    ("text", "owner"),
    [
        ("Our restore checks use a monthly sample. Is this audit evidence sufficient?", "compliance-auditor"),
        ("Do the supplied records substantiate the requirement for a quarterly test?", "compliance-auditor"),
        ("Which conclusions in the audit are unsupported by the records we have?", "compliance-auditor"),
        ("Which approval records are incomplete against the policy requirement?", "compliance-auditor"),
        ("Compare the rule thresholds for missed events and extra alerts.", "detection-engineer"),
        ("Can you check the detection logic for missed cases?", "detection-engineer"),
        ("Do our suppression rules mask expected alerts?", "detection-engineer"),
        ("The alert rule missed a signal. Which related test cases do we need?", "detection-engineer"),
        ("For a response drill, outline our handoffs and recovery decisions.", "incident-responder"),
        ("I need a response plan for an outage. Include how we escalate it.", "incident-responder"),
        ("Who should open an incident when our on-call team declares an emergency?", "incident-responder"),
        ("Plan the steps of an incident rehearsal without assuming a successful outcome.", "incident-responder"),
        ("Design timestamp conventions to keep service events in sequence.", "logging-architect"),
        ("How should we collect log records from a shared gateway?", "logging-architect"),
        ("Can you compare collecting application events centrally and at the source?", "logging-architect"),
        ("Which delegated access rights remain after a transfer?", "identity-specialist"),
        ("Are there permissions that let someone read another department's files?", "identity-specialist"),
        ("Can the submitter also approve a request in this access workflow?", "identity-specialist"),
        ("Can you rank these alerts by urgency and provide the reasoning?", "soc-analyst"),
        ("Which sign-in should the team prioritize for investigation?", "soc-analyst"),
    ],
)
def test_evaluate_the_requested_decision(text: str, owner: str) -> None:
    """Assessments, decisions and design needs can be stated as ordinary questions."""
    result = route_request(text)
    assert result.primary_profile and result.primary_profile.id == "cops-" + owner


@pytest.mark.parametrize(
    "text",
    [
        "If we put these entries into Sentinel some day, could it do anything useful?",
        "I wrote about how to plan a response to an outage. Please check the grammar.",
        "Is logging design or audit evidence the priority?",
        "I know which of those alert rules have false positives. Can you check this calendar?",
        "Is this an incident, a setup question or just an odd notification?",
        "I need a definition of the phrase unusual sign-in location. Is it about geography or time?",
        "Could you define the expression evidence gaps in an audit review?",
        "Is this a notification or an incident?",
        "I need the meaning of excessive permissions for my glossary.",
        "We plan to meet the application team. Which events should we attend?",
        "Do our grants meet the requirements for the children's sports club?",
        "Can you show us what time the audit event starts?",
        "This is a practice drill. How do I return the equipment?",
        "Does a conference require approval records for a speaker?",
        "Before we decide between reviewing sign-ins and writing a query, what should we do?",
        "Could you check which sign-in is suspicious or which role grants are too broad?",
    ],
)
def test_bare_context_does_not_request_a_specialist(text: str) -> None:
    """Ambiguous requests and everyday nontechnical meanings receive no new bonus."""
    result = route_request(text)
    assert result.status == "clarification_required"
    assert result.primary_profile is None


@pytest.mark.parametrize(
    "text",
    [
        "Would you look into the urgent alerts? We don't want to decide which alerts look suspicious yet.",
        "They asked which controls lack evidence. Can you put a reminder in the diary?",
        "We are discussing how to capture service events. When should we meet?",
        "I'm not asking you to decide which permissions are excessive.",
        "Suppose I wanted to check which log events to capture. Is that an option?",
        "Could you tell me what the term data retention means in our logging notes?",
        "No one has asked which controls lack evidence.",
        "We canceled the meeting about which sign-ins look suspicious.",
        "Which role permissions are too broad? Actually, hold off for now.",
    ],
)
def test_referenced_or_postponed_goals_get_no_outcome_bonus(text: str) -> None:
    """A reported or postponed request does not express current intent."""
    from cops.routing._outcomes import requested_outcomes

    assert not requested_outcomes(text)
    assert route_request(text).primary_profile is None


@pytest.mark.parametrize("kinds", [(), ("policy-document",)])
def test_competing_outcomes_never_consult_a_classifier(kinds: tuple[str, ...]) -> None:
    """Two affirmative review goals need a human decision even with declared evidence."""
    from cops.routing.classifier import ClassifierRequest, ClassifierResponse

    calls = []

    def classify(request: ClassifierRequest) -> ClassifierResponse:
        calls.append(request)
        return ClassifierResponse("cops-identity-specialist", 0.99)

    query = "Which permissions are excessive? Which controls lack evidence?"
    decision = route_request(
        query,
        input_kinds=kinds,
        optional_classifier=classify,
        classifier_model="test-model",
        classifier_deadline_ms=500,
        classifier_token_budget=20,
    )
    assert not calls
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None
    if not kinds:
        assert {c.profile.id for c in decision.ranked_candidates} == {
            "cops-identity-specialist",
            "cops-compliance-auditor",
        }


def test_selected_owner_and_request_bonus_precedence() -> None:
    """Respect an explicit specialist and award a complete request at most once."""
    chosen = route_request("@identity-specialist Which controls lack evidence?")
    assert chosen.primary_profile and chosen.primary_profile.id == "cops-identity-specialist"
    ranked = route_request("Review my suspicious login").ranked_candidates
    assert ranked and ranked[0].profile.id == "cops-soc-analyst"
    assert (
        sum(reason.startswith(("Matched complete request", "Matched topic and")) for reason in ranked[0].reasons) == 1
    )


def test_long_input_keeps_the_existing_scoring_path() -> None:
    """Bound the extra language recognizer even for whitespace and punctuation."""
    from cops.routing._outcomes import requested_outcomes

    question = "Which permissions are too broad?"
    assert requested_outcomes(question) == {"cops-identity-specialist"}
    assert not requested_outcomes(("a " * 256) + question)


@pytest.mark.parametrize("kinds", [(), ("policy-document",)])
@pytest.mark.parametrize(
    "query",
    [
        "Review my Microsoft Sentinel rule. I cannot recall which version to use.",
        "Review my suspicious login. I don't remember what time period to check.",
        "Please fix this Sentinel query. There are several versions and I can't remember which one failed.",
        "Please draft a KQL query. Our notes don't say which events to count.",
        "Review my suspicious login. I haven't chosen which export to use.",
        "Check for excessive permissions. The ticket didn’t specify which group to review.",
        "Please write a query in Kusto. We have not decided what to count.",
    ],
)
def test_missing_target_beats_score_and_provider(query: str, kinds: tuple[str, ...]) -> None:
    """A named task cannot replace the user's missing choice of input or scope."""
    from cops.routing.classifier import ClassifierRequest, ClassifierResponse

    def forbidden(request: ClassifierRequest) -> ClassifierResponse:
        pytest.fail("A classifier cannot supply the user's missing choice.")

    decision = route_request(
        query,
        input_kinds=kinds,
        optional_classifier=forbidden,
        classifier_model="test",
        classifier_deadline_ms=50,
        classifier_token_budget=20,
    )
    assert decision.status == "clarification_required"
    assert decision.primary_profile is None
    assert decision.clarification and "Which input" in decision.clarification["question"]


@pytest.mark.parametrize(
    ("query", "owner"),
    [
        ("Can you write a KQL query to count alerts by week?", "sentinel-kql-engineer"),
        ("Which permissions are excessive?", "identity-specialist"),
        ("Check my suspicious login", "soc-analyst"),
    ],
)
def test_known_task_still_routes(query: str, owner: str) -> None:
    """Ordinary questions about the findings do not imply a missing target."""
    profile = route_request(query).primary_profile
    assert profile and profile.id == f"cops-{owner}"


@pytest.mark.parametrize(
    ("request_text", "owner"),
    [
        ("Reconstruct what happened from this login history and point out any gaps.", "soc-analyst"),
        ("Do these two alerts describe the same activity?", "soc-analyst"),
        ("This is an alert about a new device. Does the attached history back it up?", "soc-analyst"),
        ("Sketch an incident response plan for a lost company phone.", "incident-responder"),
        ("For our outage exercise, propose a handover between shifts.", "incident-responder"),
        ("Turn the tabletop notes into a recovery checklist for our team.", "incident-responder"),
        ("Can you revise the Kusto query in my workbook to group totals by month?", "sentinel-kql-engineer"),
        ("I'd like a Sentinel query showing total event counts by day.", "sentinel-kql-engineer"),
        ("Convert the supplied summary into a KQL query for our training workbook.", "sentinel-kql-engineer"),
        ("Where does my archive permission come from on this list?", "identity-specialist"),
        ("Does this permission come through the finance group on our roster?", "identity-specialist"),
        ("Which role do these permissions come from in the supplied matrix?", "identity-specialist"),
        ("Show what this permission comes from on the museum roster.", "identity-specialist"),
        ("Where did this permission originally come from?", "identity-specialist"),
        ("Which committee does this permission come through on the guest roster?", "identity-specialist"),
        ("Does this permission derive from the role in the list?", "identity-specialist"),
        ("Which of these roles does library permission come from?", "identity-specialist"),
        ("What does the archive permission come from on this list?", "identity-specialist"),
        ("The roster lists role assignments. Which of those does guest access come from?", "identity-specialist"),
        ("Which of these permission records lacks a sponsor?", "identity-specialist"),
        ("Identify the sponsor for each permission in this register.", "identity-specialist"),
        ("Does this access come from an individual grant or group membership?", "identity-specialist"),
        ("Trace where this user's folder access comes from in these group memberships.", "identity-specialist"),
        ("Compare effective access to assigned duties in this role export.", "identity-specialist"),
        ("Which of the grants on this account permit changes?", "identity-specialist"),
        ("Propose an event schema for our application's audit logs.", "logging-architect"),
        ("Where should the app send its logs for long term storage?", "logging-architect"),
        ("What should the service log to make order changes traceable?", "logging-architect"),
        ("Measure how often the test detector fires on normal examples.", "detection-engineer"),
        ("Does this detection rule generate too many alerts in our replay?", "detection-engineer"),
        ("Show any gaps in the alert logic on this labeled data.", "detection-engineer"),
        ("Do the supplied records meet the training requirement in our policy?", "compliance-auditor"),
        ("Compare the audit period with the dates on these approvals.", "compliance-auditor"),
        ("Which of the controls still need documentary support?", "compliance-auditor"),
    ],
)
def test_action_and_domain_identify_the_requested_work(request_text: str, owner: str) -> None:
    """Recognize everyday tasks such as tracing effective access and checking proof."""
    profile = route_request(request_text).primary_profile
    assert profile and profile.id == f"cops-{owner}"


@pytest.mark.parametrize(
    "question",
    [
        "The printed incident response plan is ready. Can you check the spelling?",
        "Would you translate the heading of this Kusto query into French?",
        "I need either a Sentinel query or a response checklist for the incident.",
        "Could we review the alerts or instead draft an incident response plan?",
        "What is a Sentinel query?",
        "No longer interested in the log storage plan. Please leave it alone.",
        "Which grants support community arts projects?",
        "Compare the application dates for the two training courses.",
        "How often should the smoke detector be serviced?",
        "The service desk has the event schedule. Where should we meet?",
        "Are these controls easy to use with the new keyboard?",
        "Do these weather alerts describe the same storm?",
        "The assignment mentions audit evidence. Identify the author of the handbook.",
        "I was thinking about an audit checklist. Where should I put these notes?",
        "Can you plan an incident response? I left out which scenario the team picked.",
        "Can you fix my Sentinel query? I don't know which version is current.",
        "Could you check if this grant is excessive? The duties aren't listed.",
        "Which of the login entries need checking? I can't tell which export to use.",
    ],
)
def test_action_scope_and_subject_are_all_required(question: str) -> None:
    """A technical topic alone, a missing target or conflicting tasks should wait."""
    decision = route_request(question)
    assert decision.status == "clarification_required" and decision.primary_profile is None


@pytest.mark.parametrize(
    ("query", "owner"),
    [
        ("Look through these sign-in records and flag the ones that need attention.", "soc-analyst"),
        ("Can you give me a case summary for this alert, with the evidence?", "soc-analyst"),
        ("For the tabletop, map who makes each decision during the first shift.", "incident-responder"),
        ("Make an incident drill agenda with a backup for each decision owner.", "incident-responder"),
        ("How do I total monthly purchases by product in Kusto?", "sentinel-kql-engineer"),
        ("Give me a Sentinel query showing the maximum attendance in each room.", "sentinel-kql-engineer"),
        ("Which group memberships conflict with the employee's job duties?", "identity-specialist"),
        ("Check these role assignments for a missing business justification.", "identity-specialist"),
        ("Propose event names and required fields to track each status transition.", "logging-architect"),
        ("Design an event record for changes to the application preferences.", "logging-architect"),
        ("Calculate precision and recall from this labeled sample of alerts.", "detection-engineer"),
        ("Compare the two checks on labeled cases for false alarms.", "detection-engineer"),
        ("Do the attached records demonstrate that the quarterly review took place?", "compliance-auditor"),
        ("Match these exhibits to the obligations and identify gaps.", "compliance-auditor"),
    ],
)
def test_requested_deliverable_and_domain(query: str, owner: str) -> None:
    """A specific deliverable can name the task even without a technical job title."""
    candidate = route_request(query).primary_profile
    assert candidate and candidate.id == f"cops-{owner}"


@pytest.mark.parametrize(
    "query",
    [
        "Draft a Kusto query for the class dashboard. It should show some numbers.",
        "Can you give me a KQL query? We have two possible metrics and no decision.",
        "Which roles are excessive? I forgot which access sheet to review.",
        "Please hold the review of permissions until we choose the workforce.",
        "Compare these alert quality metrics. I don't know which dataset to use.",
        "The labels on the folder say precision and recall. Can you move it?",
        "Show the agenda for the exercise class at the gym.",
        "Can you calculate the totals for an unrelated party? Kusto is the name of our dog.",
        "Write the invitation for the conference event. Include the time fields.",
        "Both teams claim the deadline is wrong. Which schedule should I use?",
        "If permission comes through, which entries on this checklist lack approval dates?",
        "Which form should I use if permission comes from a manager?",
        "After permission comes from its owner, which boxes on this form are empty?",
        "Does the permission slip come from the stationery store?",
        "What time does permission come up for renewal on this form?",
        "Does the permission line come before the printed name?",
        "We have no permission to review the list. Which role does that permission come from?",
        "The owner refused permission to inspect the roster. Show where this permission comes from.",
        "If permission comes from the dean, can you show where guest permission comes from?",
        "We cannot use that list. Show where permission comes from.",
        "What time does the permission come from the city?",
        "Which day does permission come from the clerk?",
        "Does this invoice mention where this permission comes from?",
        "Where does this form say where this permission comes from?",
        "Should I italicize the passage on where this permission comes from?",
        "Which date should I write above where permission comes from?",
        "Does a permission come from the printer?",
        "Can you verify whether the note says whether this permission comes from a group?",
        "Does this permission come from the post office?",
        "Is this the line where permission comes from a sponsor?",
        "Does this form mention the sponsor of the folder permission?",
        "Does the permission come through the mail?",
        "Which page does the permission come from in the manual?",
        "What colour is the form this permission comes from?",
        "Review the permissions on this poster for spelling.",
        "The alert came in today. Give me a summary of last year's holiday schedule.",
    ],
)
def test_tentative_or_unrelated_deliverables(query: str) -> None:
    """Do not infer a technical decision or supply an unspecified metric."""
    assert route_request(query).primary_profile is None


@pytest.mark.parametrize(
    ("text", "owner"),
    [
        ("Translate the attached daily grouping into a Kusto query.", "sentinel-kql-engineer"),
        ("Write a Sentinel query to count logins from this event schema.", "sentinel-kql-engineer"),
        ("Design event fields for tracking the order state.", "logging-architect"),
        ("Does our evidence packet have gaps in the review period?", "compliance-auditor"),
        ("Which group memberships are hard to justify for their duties?", "identity-specialist"),
        ("For the incident exercise, draft an agenda for the first hour.", "incident-responder"),
        ("Use this detector to say which test cases we should cover.", "detection-engineer"),
    ],
)
def test_artifact_can_be_an_input_to_another_task(text: str, owner: str) -> None:
    """The requested output determines who to recommend."""
    profile = route_request(text).primary_profile
    assert profile and profile.id == f"cops-{owner}"


@pytest.mark.parametrize(
    "text",
    [
        "Translate this Kusto query into Spanish.",
        "Translate this description of converting a table into a Kusto query into Italian.",
        "What events should I log in the summer race entry form?",
        "Should I send the agenda or an attendance list for our tabletop?",
        "Can you review the permissions or just check the event names? We have to choose one.",
        "Review these permissions.csv",
        "Can you design event fields? Both requirements are mandatory but the two conflict.",
    ],
)
def test_output_requires_a_single_decided_task(text: str) -> None:
    """Ambiguous inputs, inconsistent scope and prose edits remain unassigned."""
    assert route_request(text).primary_profile is None
