"""Command-line interface for the Detection Quality & Regression Workbench."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from detectionquality.evaluator import evaluate_rule_suite
    from detectionquality.models import FixtureSuite, QualityError, Rule
    from detectionquality.reporting import render_json_report, render_markdown_report
else:
    from .evaluator import evaluate_rule_suite
    from .models import FixtureSuite, QualityError, Rule
    from .reporting import render_json_report, render_markdown_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="detectionquality",
        description="Detection quality, regression testing, and precision/recall evaluation workbench.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # evaluate command
    eval_parser = subparsers.add_parser("evaluate", help="evaluate a detection rule against fixture suite")
    eval_parser.add_argument("--rule", type=Path, required=True, help="path to rule JSON")
    eval_parser.add_argument("--fixtures", type=Path, required=True, help="path to fixture suite JSON")
    eval_parser.add_argument("--json", action="store_true", help="output structured JSON instead of Markdown")
    eval_parser.add_argument(
        "--output", type=Path, help="save the report to a new file without overwriting existing files"
    )

    # validate command
    val_parser = subparsers.add_parser("validate", help="validate rule definitions against contract schema")
    val_parser.add_argument("--rules-dir", type=Path, required=True, help="directory containing rule JSON files")

    # test-suite command
    suite_parser = subparsers.add_parser("test-suite", help="run evaluation across entire rules and fixtures directory")
    suite_parser.add_argument("--rules-dir", type=Path, required=True, help="path to rules directory")
    suite_parser.add_argument("--fixtures-dir", type=Path, required=True, help="path to fixtures directory")

    return parser


_MAX_JSON_DEPTH = 128


def _check_json_depth(value: object, *, artifact: str, depth: int = 1) -> None:
    """Count containers explicitly because JSON decoder limits vary by Python build."""
    if not isinstance(value, (list, dict)):
        return
    if depth > _MAX_JSON_DEPTH:
        raise QualityError(f"{artifact} contains JSON nested beyond parser limits.")
    for child in value.values() if isinstance(value, dict) else value:
        _check_json_depth(child, artifact=artifact, depth=depth + 1)


def _read_json(path: Path, *, artifact: str) -> dict:
    """Read a local JSON object with path-free diagnostics for invalid data."""
    try:
        content = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise QualityError(f"{artifact} must be encoded as UTF-8.") from None

    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise QualityError(f"{artifact} contains invalid JSON at line {exc.lineno}, column {exc.colno}.") from None
    except ValueError:
        raise QualityError(f"{artifact} contains a JSON number that exceeds parser limits.") from None
    except RecursionError:
        raise QualityError(f"{artifact} contains JSON nested beyond parser limits.") from None
    _check_json_depth(data, artifact=artifact)
    if not isinstance(data, dict):
        raise QualityError(f"{artifact} must contain a JSON object.")
    return data


def _percentage(value: float | None) -> str:
    return "N/A" if value is None else f"{value * 100:.1f}%"


def _save_report(path: Path, report: str, metrics: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError, ValueError:
        raise QualityError("Cannot prepare the output directory. Choose a writable directory for --output.") from None

    try:
        # Exclusive creation protects reports and inputs even on simultaneous retries.
        with path.open("x", encoding="utf-8") as destination:
            destination.write(report)
    except FileExistsError:
        raise QualityError("Output already exists. Choose a new path for --output.") from None
    except OSError, ValueError:
        raise QualityError("Cannot save the report. Choose a new path in a writable directory for --output.") from None

    print(f"Wrote quality report to {path}")
    print(
        f"Labeled fixtures: {metrics['evaluated_cases']}/{metrics['total_cases']} evaluated, "
        f"{metrics['schema_error_cases']} schema errors. "
        f"TP {metrics['true_positives']}, FP {metrics['false_positives']}, "
        f"TN {metrics['true_negatives']}, FN {metrics['false_negatives']}."
    )
    print(
        f"Precision: {_percentage(metrics['precision_on_labeled_fixtures'])}, "
        f"recall: {_percentage(metrics['recall_on_labeled_fixtures'])}."
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "evaluate":
            if not args.rule.is_file():
                raise QualityError(f"Rule file not found: {args.rule}")
            if not args.fixtures.is_file():
                raise QualityError(f"Fixture file not found: {args.fixtures}")

            rule = Rule.from_dict(_read_json(args.rule, artifact="Rule file"))
            suite = FixtureSuite.from_dict(_read_json(args.fixtures, artifact="Fixture file"))

            report_data = evaluate_rule_suite(rule, suite)

            if args.json:
                out = render_json_report(report_data)
            else:
                out = render_markdown_report(report_data)

            if args.output:
                _save_report(args.output, out, report_data["metrics"])
            else:
                print(out, end="")
            return 0

        elif args.command == "validate":
            if not args.rules_dir.is_dir():
                raise QualityError(f"Rules directory not found: {args.rules_dir}")

            count = 0
            for p in sorted(args.rules_dir.glob("*.json")):
                rule = Rule.from_dict(_read_json(p, artifact="Rule file"))
                print(f"Validated rule: {rule.rule_id} ({rule.platform}) - {rule.name}")
                count += 1
            if count == 0:
                raise QualityError(f"No rule definitions found in: {args.rules_dir}")
            print(f"\nAll {count} detection rules validated successfully.")
            return 0

        elif args.command == "test-suite":
            if not args.rules_dir.is_dir():
                raise QualityError(f"Rules directory not found: {args.rules_dir}")
            if not args.fixtures_dir.is_dir():
                raise QualityError(f"Fixtures directory not found: {args.fixtures_dir}")

            rule_files = {p.stem: p for p in args.rules_dir.glob("*.json")}
            fixture_files = {p.stem: p for p in args.fixtures_dir.glob("*.json")}
            if not rule_files:
                raise QualityError(f"No rule definitions found in: {args.rules_dir}")
            if not fixture_files:
                raise QualityError(f"No fixture suites found in: {args.fixtures_dir}")
            missing_fixtures = sorted(rule_files.keys() - fixture_files.keys())
            orphaned_fixtures = sorted(fixture_files.keys() - rule_files.keys())
            if missing_fixtures or orphaned_fixtures:
                raise QualityError(
                    f"Rule/fixture mismatch: missing fixtures={missing_fixtures}; orphaned fixtures={orphaned_fixtures}"
                )

            print("Running Detection Quality Test Suite...")
            print(f"{'Rule ID':<35} {'Platform':<15} {'Precision':<12} {'Recall':<10} {'Errors':<8} {'Status'}")
            print("-" * 93)

            all_passed = True
            for name, r_path in sorted(rule_files.items()):
                f_path = fixture_files[name]

                rule = Rule.from_dict(_read_json(r_path, artifact="Rule file"))
                suite = FixtureSuite.from_dict(_read_json(f_path, artifact="Fixture file"))
                rep = evaluate_rule_suite(rule, suite)

                metrics = rep["metrics"]
                prec = _percentage(metrics["precision_on_labeled_fixtures"])
                rec = _percentage(metrics["recall_on_labeled_fixtures"])
                errors = metrics["schema_error_cases"]
                unexpected_schema_errors = any(
                    result["outcome_classification"] == "missing_field_error" and result["expected_match"]
                    for result in rep["case_results"]
                )
                status = (
                    "PASS"
                    if metrics["false_positives"] == 0
                    and metrics["false_negatives"] == 0
                    and not unexpected_schema_errors
                    else "REVIEW"
                )
                if status == "REVIEW":
                    all_passed = False

                print(f"{rule.rule_id:<35} {rule.platform:<15} {prec:<12} {rec:<10} {errors:<8} {status}")

            return 0 if all_passed else 1

    except QualityError as exc:
        print(f"detectionquality error: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
