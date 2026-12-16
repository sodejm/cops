"""Exercise the synthetic incident in docs/VERIFICATION.md through the public CLI."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
RESULT = EXAMPLES / "intake-signin-review.json"
SOURCES = {
    "sentinel": EXAMPLES / "intake/sentinel-incidents.json",
    "splunk": EXAMPLES / "intake/splunk-events.json",
    "entra": EXAMPLES / "intake/entra-signins.json",
}
SCOPE = {
    "tenant": "tenant-a",
    "workspace": "workspace-a",
    "start": "2026-01-01T00:00:00Z",
    "end": "2026-01-02T00:00:00Z",
}
# The input order differs from the UTC timeline. Indices are zero-based.
TIMELINE = [
    ("ev-01", "entra", 0, "04:11:30"),
    ("ev-02", "sentinel", 1, "04:12:00"),
    ("ev-03", "entra", 1, "04:14:00"),
    ("ev-04", "sentinel", 0, "04:15:00"),
    ("ev-05", "splunk", 0, "04:18:00"),
    ("ev-06", "splunk", 1, "05:00:00"),
]


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def run(*args, error=None):
    result = subprocess.run(
        [sys.executable, "-B", ROOT / "scripts/investigate.py", *args],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if error:
        assert result.returncode == 2, result
        assert json.loads(result.stderr)["error"] == error
        return
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.fixture
def intake(tmp_path):
    path = tmp_path / "intake.json"
    receipt = run(
        "intake",
        "--case-id",
        "incident-402",
        "--tenant",
        SCOPE["tenant"],
        "--workspace",
        SCOPE["workspace"],
        "--start",
        SCOPE["start"],
        "--end",
        SCOPE["end"],
        "--sources",
        *(f"{source}:{file}" for source, file in SOURCES.items()),
        "--out",
        path,
    )
    assert receipt["snapshot_hash"] == digest(read(path))
    return path


def test_linked_review_reuses_the_source_observation(intake, tmp_path):
    before = read(intake)
    assert before["id"] == "incident-402" and before["scope"] == SCOPE
    assert before["results"] == []
    for item, (eid, source, index, time) in zip(before["evidence"], TIMELINE, strict=True):
        raw = read(SOURCES[source])
        row = raw["results"][index] if source == "splunk" else raw[index]
        assert item["record_ref"] == digest({"source": SOURCES[source].name, "index": index, "data": row})
        assert item["scope"] == {"tenant": "tenant-a", "workspace": "workspace-a"}
        assert item["event_time"] == f"2026-01-01T{time}Z"
        assert item["id"] == eid and item["source"] == f"{source}-export"
        assert item["assessments"] == []
    assert run("next", intake)["candidates"][0]["step_id"] == "signin-triage"
    assert run("handoff", intake, "--step", "signin-triage")["request"]["scope"] == SCOPE
    assert read(RESULT)["evidence"] == before["evidence"][:1]

    linked = tmp_path / "linked.json"
    receipt = run("import", intake, RESULT, "--out", linked)
    after = read(linked)
    assert read(intake) == before
    assert after["id"] == before["id"] and after["scope"] == SCOPE
    assert after["evidence"] == before["evidence"]
    (review,) = after["results"]
    assert review["id"] == "review-402" and review["step_id"] == "signin-triage"
    assert review["outcome"] == "inconclusive" and review["coverage"] == "partial"
    assert review["input_hash"] == digest(read(RESULT))
    assert review["evidence_ids"] == ["ev-01"] and review["new_evidence_ids"] == []
    assert receipt["snapshot_hash"] == digest(after) != digest(before)

    report = run("report", linked)
    bundle = tmp_path / "bundle"
    run("export-handoff", linked, "--out-dir", bundle)
    export = read(bundle / "handoff.json")
    for view in (report, export):
        assert view["case_id"] == before["id"] and view["snapshot_hash"] == digest(after)
        assert view["completed_results"][0]["result_id"] == review["id"]
    assert export["scope"] == SCOPE
    assert [edge["evidence_id"] for edge in report["graph"]["evidence_edges"]] == [
        item["id"] for item in before["evidence"]
    ]
    for event, item in zip(export["timeline"], before["evidence"], strict=True):
        assert event["evidence_id"] == item["id"] and event["time_utc"] == item["event_time"]
        assert event["source"] == item["source"] and event["summary"] == item["summary"]
    markdown = (bundle / "handoff.md").read_text(encoding="utf-8")
    assert before["id"] in markdown and digest(after) in markdown


def test_invalid_scope_links_and_missing_proof_are_refused(intake, tmp_path):
    copied = tmp_path / "edited.json"
    for field in ("tenant", "workspace", "event_time"):
        case = read(intake)
        item = case["evidence"][0]
        if field == "event_time":
            item[field] = "2026-01-03T00:00:00Z"
        else:
            item["scope"][field] = "other"
        copied.write_text(json.dumps(case), encoding="utf-8")
        run("validate", copied, error="contract")

    incoming = read(RESULT)
    incoming["outcome"] = "supports"
    copied.write_text(json.dumps(incoming), encoding="utf-8")
    linked = tmp_path / "linked.json"
    run("import", intake, copied, "--out", linked, error="contract")
    assert not linked.exists()
    run("import", intake, RESULT, "--out", linked)
    case = read(linked)
    case["results"][0]["evidence_ids"] = ["ev-99"]
    copied.write_text(json.dumps(case), encoding="utf-8")
    run("validate", copied, error="contract")


def test_handoff_refuses_occupied_paths_and_recovers(intake, tmp_path):
    linked = tmp_path / "linked.json"
    run("import", intake, RESULT, "--out", linked)
    args = ("export-handoff", linked, "--out-dir")
    occupied = tmp_path / "occupied"
    occupied.write_bytes(b"preserve")
    run(*args, occupied, error="input_or_io")
    assert occupied.read_bytes() == b"preserve"

    original = tmp_path / "original"
    run(*args, original)
    saved = {file.name: file.read_bytes() for file in original.iterdir()}
    assert set(saved) == {"handoff.json", "handoff.md"}
    run(*args, original, error="input_or_io")
    fresh = tmp_path / "fresh"
    run(*args, fresh)
    for folder in (original, fresh):
        assert {file.name: file.read_bytes() for file in folder.iterdir()} == saved
