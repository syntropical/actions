"""The fleet's runners keep their own package caches on local disk, so an
Actions `cache:` on a self-hosted job pays an upload and buys nothing.

This is the assertion behind the comment in python-ci.yml. It exists because the
defect was INVISIBLE without one: the step is green, and the cost lands in the
post-job cleanup, where 32 minutes of a 51-minute job went unnoticed for weeks
(syntropical/governance run 49941613844, 2026-12-17).

Run: python -m pytest scripts/sdlc/tests -q
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))

# Any setup-* action that offers a dependency cache. Each one tars a directory
# the runner already holds and ships it to the Actions cache service.
CACHING_ACTIONS = re.compile(r"actions/setup-(python|node|java|go|dotnet)@")


def _steps(doc):
    for job in (doc.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if isinstance(step, dict):
                yield step


def _cache_inputs():
    """(workflow, step name, cache expression) for every cache-capable setup step."""
    for wf in WORKFLOWS:
        doc = yaml.safe_load(wf.read_text())
        if not isinstance(doc, dict):
            continue
        for step in _steps(doc):
            uses = str(step.get("uses", ""))
            if not CACHING_ACTIONS.search(uses):
                continue
            cache = (step.get("with") or {}).get("cache")
            if cache in (None, "", False):
                continue
            yield wf.name, step.get("name", uses), str(cache)


def test_workflows_are_discoverable():
    """Guards the glob: a test that silently scans nothing always passes."""
    assert WORKFLOWS, f"no workflows found under {ROOT / '.github' / 'workflows'}"
    assert (ROOT / ".github" / "workflows" / "python-ci.yml") in WORKFLOWS


@pytest.mark.parametrize("wf,step,cache", list(_cache_inputs()) or [(None, None, None)])
def test_dependency_cache_is_gated_on_a_github_hosted_runner(wf, step, cache):
    if wf is None:
        pytest.skip("no cache-capable setup steps in this repo")
    assert "runner.environment" in cache and "github-hosted" in cache, (
        f"{wf}: step {step!r} sets cache={cache!r} unconditionally.\n"
        "On this fleet's self-hosted runners the package cache already persists on\n"
        "local disk between jobs, so the Actions cache restores nothing useful and the\n"
        "post-job save uploads the whole shared directory (measured: 1.6 GB at\n"
        "0.8 MB/s, 32m of a 51m job, to speed up a 39s install).\n"
        "Gate it: cache: ${{ runner.environment == 'github-hosted' && '<mgr>' || '' }}"
    )


def test_python_ci_still_offers_the_cache_on_github_hosted():
    """The gate must narrow the cache, not delete it: hosted runners still benefit."""
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "python-ci.yml").read_text())
    setup = [s for s in _steps(doc) if s.get("name") == "Set up Python"]
    assert len(setup) == 1, "expected exactly one 'Set up Python' step"
    cache = str((setup[0].get("with") or {})["cache"])
    assert "'pip'" in cache, f"the pip cache was removed outright, not gated: {cache!r}"
    assert "inputs.installer == 'pip'" in cache, (
        "the cache must still be off for uv callers, which never populate the pip dir: "
        f"{cache!r}"
    )
