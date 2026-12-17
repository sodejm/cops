# Repository path setup precedes standalone entry point imports.
# ruff: noqa: E402
"""Comprehensive unit tests for Detection Quality Workbench."""

import json
import sys
from pathlib import Path
from unittest.mock import mock_open

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = PLUGIN_ROOT.parent.parent

if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from detectionquality.cli import (
    _read_json,
)
from detectionquality.cli import (
    main as cli_main,
)
from detectionquality.evaluator import (
    evaluate_fixture_case,
    evaluate_rule_suite,
)
from detectionquality.models import (
    FixtureCase,
    FixtureSuite,
    QualityError,
    Rule,
)
from detectionquality.reporting import (
    render_json_report,
    render_markdown_report,
)
from detectionquality.static_analysis import (
    analyze_rule_dependencies,
)


@pytest.fixture
def rules_dir() -> Path:
    return PLUGIN_ROOT / "rules"


@pytest.fixture
def fixtures_dir() -> Path:
    return PLUGIN_ROOT / "fixtures"


@pytest.fixture
def kql_rule(rules_dir: Path) -> Rule:
    path = rules_dir / "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN.json"
    return Rule.from_dict(json.loads(path.read_text(encoding="utf-8")))


@pytest.fixture
def kql_fixtures(fixtures_dir: Path) -> FixtureSuite:
    path = fixtures_dir / "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN.json"
    return FixtureSuite.from_dict(json.loads(path.read_text(encoding="utf-8")))


@pytest.fixture
def spl_rule(rules_dir: Path) -> Rule:
    path = rules_dir / "RULE-SPL-DEFENDER-POWERSHELL-EXEC.json"
    return Rule.from_dict(json.loads(path.read_text(encoding="utf-8")))


@pytest.fixture
def spl_fixtures(fixtures_dir: Path) -> FixtureSuite:
    path = fixtures_dir / "RULE-SPL-DEFENDER-POWERSHELL-EXEC.json"
    return FixtureSuite.from_dict(json.loads(path.read_text(encoding="utf-8")))


def test_rule_loading_and_validation(kql_rule: Rule, spl_rule: Rule):
    """Verify loading and properties of both Sentinel KQL and Splunk SPL rules."""
    assert kql_rule.rule_id == "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN"
    assert kql_rule.platform == "sentinel_kql"
    assert "IPAddress" in kql_rule.required_fields

    assert spl_rule.rule_id == "RULE-SPL-DEFENDER-POWERSHELL-EXEC"
    assert spl_rule.platform == "splunk_spl"
    assert "ScriptBlockText" in spl_rule.required_fields
    assert spl_rule.suppression_window == "none"


def test_malformed_rule_raises_error():
    """Verify missing required fields raises QualityError."""
    with pytest.raises(QualityError, match="Missing required rule field"):
        Rule.from_dict({"rule_id": "RULE-TEST"})


def test_fixture_suite_rejects_duplicate_case_ids(kql_fixtures: FixtureSuite):
    """A supplied suite cannot silently overwrite or double-count a case identity."""
    duplicate = kql_fixtures.cases[0].to_dict()
    data = kql_fixtures.to_dict()
    data["cases"].append(duplicate)

    with pytest.raises(QualityError, match="duplicate case IDs"):
        FixtureSuite.from_dict(data)


def test_evaluation_rejects_fixture_suite_for_another_rule(kql_rule: Rule, spl_fixtures: FixtureSuite):
    """A same-basename artifact must still bind to the rule declared inside it."""
    with pytest.raises(QualityError, match="Fixture suite targets"):
        evaluate_rule_suite(kql_rule, spl_fixtures)


def test_static_analysis_flags_missing_fields(kql_rule: Rule, kql_fixtures: FixtureSuite):
    """Verify static analysis flags deliberately removed fields and detects schema drift."""
    analysis = analyze_rule_dependencies(kql_rule, list(kql_fixtures.cases))
    assert analysis["required_fields_present"] is False
    assert "IPAddress" in analysis["missing_fields"]
    assert analysis["schema_drift_detected"] is True


def test_kql_evaluation_metrics(kql_rule: Rule, kql_fixtures: FixtureSuite):
    """Verify reference evaluation metrics on labeled KQL fixtures."""
    report = evaluate_rule_suite(kql_rule, kql_fixtures)
    metrics = report["metrics"]
    assert metrics["total_cases"] == 11
    assert metrics["evaluated_cases"] == 9
    assert metrics["schema_error_cases"] == 2
    assert metrics["true_positives"] == 4
    assert metrics["true_negatives"] == 5
    assert metrics["false_positives"] == 0
    assert metrics["false_negatives"] == 0
    assert metrics["precision_on_labeled_fixtures"] is None
    assert metrics["recall_on_labeled_fixtures"] is None


def test_spl_evaluation_metrics(spl_rule: Rule, spl_fixtures: FixtureSuite):
    """Verify reference evaluation metrics on labeled SPL fixtures."""
    report = evaluate_rule_suite(spl_rule, spl_fixtures)
    metrics = report["metrics"]
    assert metrics["total_cases"] == 7
    assert metrics["evaluated_cases"] == 6
    assert metrics["schema_error_cases"] == 1
    assert metrics["true_positives"] == 3
    assert metrics["true_negatives"] == 3
    assert metrics["false_positives"] == 0
    assert metrics["false_negatives"] == 0
    assert metrics["precision_on_labeled_fixtures"] is None
    assert metrics["recall_on_labeled_fixtures"] is None
    outcomes = {result["case_id"]: result["outcome_classification"] for result in report["case_results"]}
    assert outcomes["CASE-SPL-BND-NO-SUPPRESSION"] == "boundary_handled"
    assert (
        next(result for result in report["case_results"] if result["case_id"] == "CASE-SPL-BND-NO-SUPPRESSION")[
            "actual_match"
        ]
        is True
    )


def test_false_positive_and_negative_detection(kql_rule: Rule):
    """Verify that a noisy case causes a false positive and lowers precision."""
    # Create a noisy case: expected_match=False, but telemetry has external IP and Azure Portal login
    noisy_case = FixtureCase(
        case_id="CASE-NOISY-TEST",
        label="negative",
        expected_match=False,
        events=(
            {
                "TimeGenerated": "2026-10-01T12:00:00Z",
                "UserPrincipalName": "user@contoso.com",
                "IPAddress": "203.0.113.50",
                "ResultType": 0,
                "AppDisplayName": "Azure Portal",
            },
        ),
    )
    result = evaluate_fixture_case(noisy_case, kql_rule)
    assert result.actual_match is True
    assert result.outcome_classification == "false_positive"


def test_false_negative_detection(kql_rule: Rule):
    """Verify that a missed attack case causes a false negative and lowers recall."""
    # Create missed attack case: expected_match=True, but ResultType is failed (50126)
    missed_case = FixtureCase(
        case_id="CASE-MISSED-TEST",
        label="positive",
        expected_match=True,
        events=(
            {
                "TimeGenerated": "2026-10-01T12:00:00Z",
                "UserPrincipalName": "attacker@contoso.com",
                "IPAddress": "203.0.113.50",
                "ResultType": 50126,
                "AppDisplayName": "Azure Portal",
            },
        ),
    )
    result = evaluate_fixture_case(missed_case, kql_rule)
    assert result.actual_match is False
    assert result.outcome_classification == "false_negative"


def test_markdown_and_json_reports(kql_rule: Rule, kql_fixtures: FixtureSuite):
    """Verify report formatting in Markdown and JSON."""
    report_data = evaluate_rule_suite(kql_rule, kql_fixtures)

    # Markdown
    md = render_markdown_report(report_data)
    assert "# Detection Quality & Regression Report" in md
    assert "Reference-evaluator output indicates fixture precision/recall only" in md
    assert "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN" in md
    assert "N/A (schema errors)" in md

    # JSON
    js = render_json_report(report_data)
    parsed = json.loads(js)
    assert parsed["schema_version"] == "cops.detection-quality-report/v2"
    assert parsed["rule"]["rule_id"] == "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN"


@pytest.mark.parametrize(("opening", "closing"), [("[", "]"), ('{"item":', "}")])
def test_json_depth_counts_root_and_nested_containers(tmp_path: Path, opening: str, closing: str) -> None:
    """Accept 128 containers and reject 129 even on a permissive JSON decoder."""
    path = tmp_path / "input.json"
    for count in (127, 128):
        path.write_text('{"value":' + opening * count + '"[{}]"' + closing * count + "}", encoding="utf-8")
        if count == 127:
            assert "value" in _read_json(path, artifact="Rule file")
        else:
            with pytest.raises(QualityError, match="Rule file contains JSON nested beyond parser limits"):
                _read_json(path, artifact="Rule file")


def test_cli_execution(rules_dir: Path, fixtures_dir: Path, tmp_path: Path):
    """Verify CLI validate, evaluate, and test-suite commands."""
    # 1. validate
    assert cli_main(["validate", "--rules-dir", str(rules_dir)]) == 0

    # 2. evaluate
    r_path = rules_dir / "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN.json"
    f_path = fixtures_dir / "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN.json"
    out_file = tmp_path / "report.md"
    assert cli_main(["evaluate", "--rule", str(r_path), "--fixtures", str(f_path), "--output", str(out_file)]) == 0
    assert out_file.exists()

    # 3. test-suite
    assert cli_main(["test-suite", "--rules-dir", str(rules_dir), "--fixtures-dir", str(fixtures_dir)]) == 0


@pytest.mark.parametrize(
    ("command", "artifact"),
    [
        ("evaluate", "Rule"),
        ("evaluate", "Fixture"),
        ("validate", "Rule"),
        ("test-suite", "Rule"),
        ("test-suite", "Fixture"),
    ],
)
@pytest.mark.parametrize(
    ("invalid_data", "diagnostic"),
    [
        (b"{", "contains invalid JSON at line 1, column 2."),
        (b"\xff", "must be encoded as UTF-8."),
        (b"null", "must contain a JSON object."),
        (b'{"value":' + b"1" * 10000 + b"}", "contains a JSON number that exceeds parser limits."),
        (b'{"value":' + b"[" * 100000 + b"0" + b"]" * 100000 + b"}", "contains JSON nested beyond parser limits."),
    ],
    ids=["invalid-json", "invalid-utf8", "non-object", "oversized-integer", "deeply-nested"],
)
def test_cli_rejects_malformed_input_and_recovers(
    command: str,
    artifact: str,
    invalid_data: bytes,
    diagnostic: str,
    rules_dir: Path,
    fixtures_dir: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
):
    name = "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN.json"
    rule = tmp_path / "rules" / name
    fixtures = tmp_path / "fixtures" / name
    rule.parent.mkdir()
    fixtures.parent.mkdir()
    rule.write_bytes((rules_dir / name).read_bytes())
    fixtures.write_bytes((fixtures_dir / name).read_bytes())
    report = tmp_path / "report.json"
    if command == "evaluate":
        args = [command, "--rule", str(rule), "--fixtures", str(fixtures), "--json", "--output", str(report)]
    else:
        args = [command, "--rules-dir", str(rule.parent)]
        if command == "test-suite":
            args.extend(["--fixtures-dir", str(fixtures.parent)])

    invalid_file = rule if artifact == "Rule" else fixtures
    original_data = invalid_file.read_bytes()
    invalid_file.write_bytes(invalid_data)

    assert cli_main(args) == 2
    assert capsys.readouterr().err == f"detectionquality error: {artifact} file {diagnostic}\n"
    assert not report.exists()

    invalid_file.write_bytes(original_data)
    assert cli_main(args) == 0
    assert capsys.readouterr().err == ""
    if command == "evaluate":
        assert json.loads(report.read_text(encoding="utf-8"))["schema_version"] == "cops.detection-quality-report/v2"


def test_cli_suite_requires_review_for_positive_case_with_missing_telemetry(kql_rule: Rule, tmp_path: Path):
    """An expected alert cannot be treated as a passing schema-drift boundary case."""
    rules_dir = tmp_path / "rules"
    fixtures_dir = tmp_path / "fixtures"
    rules_dir.mkdir()
    fixtures_dir.mkdir()
    (rules_dir / "rule.json").write_text(json.dumps(kql_rule.to_dict()), encoding="utf-8")
    suite = FixtureSuite(
        fixture_suite_id="positive-missing-telemetry",
        target_rule_id=kql_rule.rule_id,
        cases=(
            FixtureCase(
                case_id="missing-ip",
                label="positive",
                expected_match=True,
                events=(
                    {
                        "TimeGenerated": "2026-10-01T12:00:00Z",
                        "UserPrincipalName": "admin@example.test",
                        "ResultType": 0,
                        "AppDisplayName": "Azure Portal",
                    },
                ),
            ),
        ),
    )
    (fixtures_dir / "rule.json").write_text(json.dumps(suite.to_dict()), encoding="utf-8")

    assert cli_main(["test-suite", "--rules-dir", str(rules_dir), "--fixtures-dir", str(fixtures_dir)]) == 1


@pytest.fixture
def evaluate_args(tmp_path: Path, rules_dir: Path, fixtures_dir: Path) -> list[str]:
    """Run all save and input-collision checks on disposable copies."""
    name = "RULE-KQL-ENTRA-ANOMALOUS-SIGNIN.json"
    rule = tmp_path / "rule.json"
    fixtures = tmp_path / "fixtures.json"
    rule.write_bytes((rules_dir / name).read_bytes())
    fixtures.write_bytes((fixtures_dir / name).read_bytes())
    return ["evaluate", "--rule", str(rule), "--fixtures", str(fixtures)]


@pytest.mark.parametrize("json_output", [False, True])
def test_evaluate_save_and_retry(evaluate_args: list[str], json_output: bool, tmp_path: Path, capsys):
    args = [*evaluate_args, *(["--json"] if json_output else [])]
    assert cli_main(args) == 0
    report = capsys.readouterr().out
    if json_output:
        assert json.loads(report)["schema_version"] == "cops.detection-quality-report/v2"
    else:
        assert report.startswith("# Detection Quality & Regression Report:")
        assert "Wrote quality report" not in report

    path = tmp_path / "new" / "report"
    assert cli_main([*args, "--output", str(path)]) == 0
    saved = capsys.readouterr()
    assert path.read_text(encoding="utf-8") == report
    original = path.read_bytes()

    # Retry with different bytes so an accidental overwrite is observable.
    retry = [*evaluate_args, *([] if json_output else ["--json"]), "--output", str(path)]
    result = cli_main(retry)
    failure = capsys.readouterr()
    assert path.read_bytes() == original
    assert result == 2
    assert not failure.out
    assert "already exists" in failure.err and "new path" in failure.err
    assert not saved.err
    assert saved.out.splitlines() == [
        f"Wrote quality report to {path}",
        "Labeled fixtures: 9/11 evaluated, 2 schema errors. TP 4, FP 0, TN 5, FN 0.",
        "Precision: N/A, recall: N/A.",
    ]


@pytest.mark.parametrize("destination", ["rule.json", "fixtures.json", "existing", "link"])
def test_evaluate_preserves_existing_files(evaluate_args: list[str], destination: str, tmp_path: Path, capsys):
    existing = tmp_path / "existing"
    existing.write_bytes(b"keep these bytes\xff")
    target = tmp_path / destination
    if destination == "link":
        target.hardlink_to(existing)
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    result = cli_main([*evaluate_args, "--output", str(target)])
    assert {p: p.read_bytes() for p in tmp_path.iterdir()} == before
    assert result == 2
    failure = capsys.readouterr()
    assert not failure.out
    assert "already exists" in failure.err and "new path" in failure.err
    assert str(target) not in failure.err


def test_evaluate_bad_destination_and_recovery(evaluate_args: list[str], tmp_path: Path, capsys):
    blocker = tmp_path / "not-a-directory"
    blocker.write_bytes(b"unchanged")
    assert cli_main([*evaluate_args, "--output", str(blocker / "report")]) == 2
    failure = capsys.readouterr()
    assert blocker.read_bytes() == b"unchanged"
    assert not failure.out
    assert "writable" in failure.err and "Traceback" not in failure.err
    assert str(blocker) not in failure.err

    fixtures = tmp_path / "fixtures.json"
    suite = json.loads(fixtures.read_bytes())
    suite["cases"] = suite["cases"][:1]
    fixtures.write_text(json.dumps(suite), encoding="utf-8")
    assert cli_main([*evaluate_args, "--output", str(tmp_path / "fresh")]) == 0
    receipt = capsys.readouterr()
    assert "1/1 evaluated, 0 schema errors" in receipt.out
    assert "Precision: 100.0%, recall: 100.0%." in receipt.out
    assert not receipt.err


def test_evaluate_write_failure_has_no_success_receipt(evaluate_args: list[str], tmp_path: Path, capsys, monkeypatch):
    target = tmp_path / "report"
    real_open = Path.open
    failed_open = mock_open()
    failed_open.return_value.write.side_effect = OSError("private write failure")

    def open_file(path, *args, **kwargs):
        if path == target:
            return failed_open(*args, **kwargs)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_file)
    assert cli_main([*evaluate_args, "--output", str(target)]) == 2
    failure = capsys.readouterr()
    assert not failure.out
    assert "Cannot save" in failure.err and "new path" in failure.err
    assert "private write failure" not in failure.err
