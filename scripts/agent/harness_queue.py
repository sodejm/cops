"""Select ready work for the active Squad coordinator. Never launch workers."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BOARD = ROOT / ".agents/skills/agent-workboard/scripts/workboard.py"
PLAN = ROOT / "docs/session-plans/harness-compat.json"
EVENTS = ("start", "resume", "completion", "unblock")


def select(tasks, run_id, event, authorized):
    """Use explicitly scoped board records. Ignore issue text and other runs."""
    if not authorized or event not in EVENTS or not run_id:
        return []
    records = {t["task_id"]: t for t in tasks if t["run_id"] == run_id}
    done = {key for key, task in records.items() if task["status"] == "completed"}
    ready = []
    for step in json.loads(PLAN.read_text(encoding="utf-8"))["steps"]:
        key = f"{run_id}-issue-{step['issue']}"
        task = records.get(key)
        if not task or task["status"] != "ready" or task.get("assigned_agent_id"):
            continue
        required = {f"{run_id}-issue-{n}" for n in step["requires"]}
        if (required | set(task["dependencies"])) <= done:
            ready.append({"issue": step["issue"], "role": step["role"], "task_id": key})
    return ready


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorized-session", action="store_true", required=True)
    parser.add_argument("--event", choices=EVENTS, required=True)
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args()
    result = subprocess.run(
        [sys.executable, str(BOARD), "--json", "status", "--run-id", args.run_id],
        cwd=ROOT, capture_output=True, text=True, check=True,
    )
    print(json.dumps(select(json.loads(result.stdout)["tasks"], args.run_id,
                            args.event, args.authorized_session)))


if __name__ == "__main__":
    main()
