"""The main-into-stage sync merges only when every check on its pull request passed.

Runs the workflow's own script against a stand-in for ``gh``. It used to hand the merge to GitHub's
auto-merge, which waits only for required checks; most stage branches require none, so a sync merged
at once, over checks that then failed.

This suite lives beside the workflow it executes. It was written in syntropical/governance, where the
reusable first landed, and moved here with it so the file the tests assert stays the file every caller
runs. Every repository in the fleet calls that workflow; none of them tests it, and this is the only
suite that does.

Run: python -m pytest scripts/sdlc/tests -q
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
FLOWS = ROOT / ".github/workflows"
RUN = yaml.safe_load((FLOWS / "sync-main-to-stage-run.yml").read_text())
SYNC = next(s for s in RUN["jobs"]["sync"]["steps"] if "run" in s)
SHA = "a" * 40

FAKE_GH = """#!{python}
import json, os, sys
a, d = sys.argv[1:], os.environ["FAKE"]
s = json.load(open(d + "/state.json"))
open(d + "/calls", "a").write(" ".join(a[:3]) + "\\n")
if a[:2] == ["api", "graphql"]:
    if s["unreadable"]: sys.exit(1)
    seen = open(d + "/calls").read().count("api graphql")      # each look may find newer checks
    print(json.dumps(s["looks"][min(seen, len(s["looks"])) - 1]))
elif a[0] == "api":
    if "compare" in a[1]: print(json.dumps(s["compare"]))
elif a[:2] == ["pr", "list"]: print(7 if s["open"] else "")
elif a[:2] == ["pr", "create"]: print("https://github.com/o/r/pull/7")
elif a[:2] == ["pr", "view"]: print(json.dumps(s["pr"]))
elif a[:2] == ["pr", "merge"]: sys.exit(1) if s["refuse"] else open(d + "/merged", "a").write(" ".join(a[2:]) + "\\n")
else: sys.exit(9)
"""


def check(conclusion="SUCCESS", at="10:00", name="Tests", workflow="CI", event="pull_request"):
    return {"__typename": "CheckRun", "name": name, "workflowName": workflow, "conclusion": conclusion,
            "status": "COMPLETED" if conclusion else "IN_PROGRESS", "startedAt": f"2026-01-01T{at}:00Z", "event": event}


def graphql(checks):
    nodes = [{"__typename": "CheckRun", "name": c["name"], "conclusion": c["conclusion"] or None, "startedAt": c["startedAt"],
              "checkSuite": {"workflowRun": {"event": c.get("event", "pull_request"), "workflow": {"name": c["workflowName"]}}}}
             if c["__typename"] == "CheckRun" else c for c in checks]
    rollup = {"contexts": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": nodes}} if nodes else None
    return {"data": {"repository": {"pullRequest": {"commits": {"nodes": [{"commit": {"statusCheckRollup": rollup}}]}}}}}


@pytest.fixture
def sync(tmp_path):
    if not shutil.which("jq"):
        pytest.skip("jq is not installed")
    fake, bin_ = tmp_path / "fake", tmp_path / "bin"
    fake.mkdir(), bin_.mkdir()
    (bin_ / "gh").write_text(FAKE_GH.replace("{python}", sys.executable))
    (bin_ / "sleep").write_text("#!/bin/sh\n")
    for tool in bin_.iterdir():
        tool.chmod(0o755)

    def run(checks=(), then=(), opened=True, status="ahead", mergeable="MERGEABLE", labels=(), dry=False, unreadable=False,
            created="2026-01-01T10:00:00Z", refuse=False):
        (fake / "state.json").write_text(json.dumps({
            "open": opened, "unreadable": unreadable, "refuse": refuse, "looks": [graphql(c) for c in (checks, *then)], "compare": {"s": status, "a": 2, "b": 0},
            "pr": {"state": "OPEN", "mergeable": mergeable, "headRefOid": SHA, "createdAt": created,
                   "labels": [{"name": n} for n in labels]}}))
        env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE": str(fake), "REPO": "o/r", "GH_TOKEN": "x",
               "DRY": "true" if dry else "false", "RUNNER_TEMP": str(tmp_path),
               "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}
        script = tmp_path / "step.sh"
        script.write_text(SYNC["run"])
        out = subprocess.run(["bash", "-e", str(script)], env=env, capture_output=True, text=True)
        merged = (fake / "merged").read_text() if (fake / "merged").exists() else ""
        return out.returncode, merged, out.stdout + out.stderr, (fake / "calls").read_text()
    return run


def test_a_green_sync_merges_with_a_merge_commit_at_the_commit_that_was_checked(sync):
    code, merged, log, _ = sync([check(), check(name="Lint"), check("SKIPPED", name="Deploy")])
    assert code == 0 and f"--match-head-commit {SHA}" in merged and "--merge" in merged, log
    assert "--squash" not in merged and "--auto" not in merged


@pytest.mark.parametrize("bad", [
    check("FAILURE"), check("TIMED_OUT"), check("CANCELLED"), check("ACTION_REQUIRED"), check("STARTUP_FAILURE"),
    {"__typename": "StatusContext", "context": "x", "state": "FAILURE"}])
def test_a_failed_check_leaves_the_sync_open_and_fails_the_run(sync, bad):
    code, merged, log, _ = sync([check(name="Lint"), bad])
    assert merged == "" and code == 1 and "::error" in log, log


@pytest.mark.parametrize("bad", [check(""), {"__typename": "StatusContext", "context": "x", "state": "PENDING"}])
def test_a_check_still_running_leaves_it_to_automerge(sync, bad):
    code, merged, log, _ = sync([check(name="Lint"), bad])
    assert merged == "" and code == 0 and "still running" in log, log


def test_it_merges_within_the_run_when_the_checks_finish_soon(sync):
    code, merged, log, _ = sync([], then=[[check("")], [check()]], opened=False, created="2999-01-01T00:00:00Z")
    assert code == 0 and "--merge" in merged, log


def test_a_sync_that_turns_green_on_the_last_look_still_merges(sync):
    """Merging needs two green looks in a row, and the loop's budget is 24 of them.

    So a sync whose checks finish on the 24th look used to be abandoned one look short -- and
    reported as `GitHub would not merge`, having never called `gh pr merge` at all. That message
    sent a reader to branch protection and --match-head-commit for a bug that was neither.
    Seen in syntropical/calendar run 52696838462: look 23 pending, look 24 green, failed there.
    """
    code, merged, log, _ = sync([check("")], then=[[check("")]] * 22 + [[check()]])
    assert code == 0 and "--merge" in merged, log
    assert "would not merge" not in log


def test_a_merge_github_really_refuses_is_still_reported(sync):
    """The error above has to keep meaning what it says: asked, and refused."""
    code, merged, log, _ = sync([check()], refuse=True)
    assert merged == "" and code == 1 and "would not merge" in log, log


def test_a_check_listed_late_is_not_missed(sync):
    # The quick checks can pass before a slower workflow has even listed its own.
    code, merged, log, _ = sync([check()], then=[[check(), check("FAILURE", name="Lint")]])
    assert merged == "" and code == 1, log


@pytest.mark.parametrize("other", [
    check("", name="sync / Sync main to stage", workflow="Sync main to stage", event="push"),        # this run
    check("FAILURE", name="sync / Sync main to stage", workflow="Sync main to stage", event="push"),   # an earlier one
    check("", name="merge / merge", workflow="automerge", event="workflow_run"),
    check("FAILURE", name="publish", workflow="Publish canonical base image", event="push")])
def test_checks_from_pushes_to_main_do_not_count(sync, other):
    code, merged, log, _ = sync([check(), other])
    assert code == 0 and "--merge" in merged, log


def test_checks_from_pushes_to_main_are_not_enough_either(sync):
    assert sync([check(event="push")])[1] == ""


def test_nothing_merges_when_the_checks_cannot_be_read(sync):
    code, merged, log, _ = sync([check()], unreadable=True)
    assert merged == "" and "could not be read" in log


def test_a_failure_is_reported_even_while_another_check_runs(sync):
    code, merged, _, _ = sync([check("FAILURE"), check("", name="Lint")])
    assert merged == "" and code == 1


def test_a_cancelled_run_does_not_count_once_the_same_check_passed_later(sync):
    assert "--merge" in sync([check("CANCELLED"), check(at="10:01")])[1]


def test_a_sync_opened_by_this_run_never_merges_before_its_checks_are_listed(sync):
    code, merged, log, calls = sync([], opened=False, created="2999-01-01T00:00:00Z")
    assert "pr create" in calls and merged == "" and code == 0, log


def test_a_sync_no_check_ever_ran_on_is_reported_not_merged(sync):
    code, merged, log, _ = sync([])
    assert merged == "" and code == 1 and "no checks" in log, log


def test_the_hold_label_stops_it(sync):
    code, merged, _, _ = sync([check()], labels=["hold"])
    assert merged == "" and code == 0


def test_a_conflict_is_reported(sync):
    code, merged, log, _ = sync([check()], mergeable="CONFLICTING")
    assert merged == "" and code == 1 and "conflict" in log


@pytest.mark.parametrize("status", ["identical", "behind"])
def test_nothing_happens_when_stage_already_has_main(sync, status):
    code, merged, _, calls = sync([check()], status=status)
    assert code == 0 and merged == "" and "pr " not in calls


def test_a_dry_run_changes_nothing(sync):
    code, merged, _, calls = sync([check()], dry=True)
    assert code == 0 and merged == "" and "pr create" not in calls


def test_the_call_surface_every_module_depends_on_is_unchanged():
    """Every caller in the fleet passes these names, pinned at @main, and none of them tests it.

    Renaming an input or the secret here breaks all of them at once, at the next push to their
    `main` -- not in a pull request, where someone would see it first.
    """
    call = RUN[True]["workflow_call"]                           # YAML reads `on` as True
    assert set(call["inputs"]) == {"app-id", "dry-run"}
    assert call["inputs"]["app-id"]["required"] is True
    assert call["inputs"]["dry-run"]["default"] is False
    assert set(call["secrets"]) == {"app-private-key"}
    assert call["secrets"]["app-private-key"]["required"] is True


def test_the_mirror_can_never_run_this_on_a_partner_main():
    """Each module's caller is mirrored to its partners' `main`. The gate is what stops it there.

    `vars` and `github.repository` resolve in the CALLING repository, so the off switch and each
    module's own runner label still apply.
    """
    job = RUN["jobs"]["sync"]
    assert "github.repository_owner == 'syntropical'" in job["if"]
    assert "vars.SYNC_MAIN_TO_STAGE != 'off'" in job["if"]


def test_this_repo_runs_the_workflow_it_ships():
    own = yaml.safe_load((FLOWS / "sync-main-to-stage.yml").read_text())
    assert own["jobs"]["sync"]["uses"] in {
        "./.github/workflows/sync-main-to-stage-run.yml",
        "syntropical/actions/.github/workflows/sync-main-to-stage-run.yml@main"}
