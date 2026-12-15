"""Executable project preparation contracts."""

import json
import subprocess
import sys

from pytest_bdd import given, scenarios, then, when

from cops.skill_install import install_skills

scenarios("../../specs/features/harness_compat.feature")


@given("an empty harness project", target_fixture="project")
def empty_project(tmp_path):
    return tmp_path


@when("Copilot and Devin prepare the project", target_fixture="result")
def prepare(project):
    install_skills("copilot", project)
    return install_skills("devin", project)


@then("the second installation reuses all 38 shared skills")
def reused(result):
    assert len(result["unchanged"]) == 38
    assert not result["installed"]


@when("the operator checks all layouts", target_fixture="check")
def check_layouts(project):
    return subprocess.run(
        [sys.executable, "-m", "cops", "harness", "check", "--all", "--root", project, "--json"],
        capture_output=True,
        text=True,
        check=False,
    )


@then("missing layouts are reported without creating files")
def missing(check, project):
    assert check.returncode == 1
    assert json.loads(check.stdout)["drift"]
    assert not list(project.iterdir())
