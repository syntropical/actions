"""install-cosign keeps one verified cosign on a persistent runner.

The cache is shared by every job on the machine, so it is treated as untrusted:
the job's own copy is checksummed on every run, cached or not. A binary that
does not match the pin must never reach PATH, because it would sign releases.

Run: python -m pytest scripts/sdlc/tests -q
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
ACTION = ROOT / "install-cosign"
GOOD = b"#!/bin/sh\necho genuine\n"
BAD = b"#!/bin/sh\necho tampered\n"


@pytest.fixture
def run(tmp_path):
    """Run the real script with its pins swapped for GOOD's, and curl stubbed."""
    text = (ACTION / "install.sh").read_text()
    text, swapped = re.subn(r"\b[0-9a-f]{64}\b", hashlib.sha256(GOOD).hexdigest(), text)
    assert swapped == 2, "expected one pinned checksum per architecture"
    script = tmp_path / "install.sh"
    script.write_text(text)
    helper = ACTION / "cosign-retry"
    (tmp_path / helper.name).write_text(helper.read_text())

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    served, calls = tmp_path / "served", tmp_path / "calls"
    served.write_bytes(GOOD)
    curl = bin_dir / "curl"
    curl.write_text(
        '#!/bin/bash\necho "$@" >> "%s"\n'
        'while [ $# -gt 0 ]; do [ "$1" = "-o" ] && out="$2"; shift; done\n'
        'cp "%s" "$out"\n' % (calls, served)
    )
    curl.chmod(0o755)
    cache = tmp_path / "cache"
    cache.mkdir()

    class Runner:
        cached = property(lambda self: [p for p in cache.rglob("*") if p.is_file()])
        downloads = property(
            lambda self: len(calls.read_text().splitlines()) if calls.exists() else 0
        )

        def serve(self, data):
            served.write_bytes(data)

        def __call__(self, arch="X64", tool_cache=cache):
            temp = Path(os.path.realpath(tmp_path)) / f"job{len(list(tmp_path.glob('job*')))}"
            temp.mkdir()
            path_file = temp / "github_path"
            env = {
                "PATH": f"{bin_dir}:{os.environ['PATH']}",
                "RUNNER_OS": "Linux",
                "RUNNER_ARCH": arch,
                "RUNNER_TEMP": str(temp),
                "GITHUB_PATH": str(path_file),
            }
            if tool_cache is not None:
                env["RUNNER_TOOL_CACHE"] = str(tool_cache)
            proc = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True)
            on_path = path_file.read_text().strip() if path_file.exists() else None
            return proc, (Path(on_path) / "cosign" if on_path else None)

    r = Runner()
    r.cache = cache
    return r


def _output(binary):
    return subprocess.run([str(binary)], capture_output=True, text=True, check=True).stdout.strip()


def test_first_run_downloads_verifies_and_keeps_a_copy(run):
    proc, binary = run()
    assert proc.returncode == 0, proc.stderr
    assert _output(binary) == "genuine"
    assert run.downloads == 1
    assert [p.read_bytes() for p in run.cached] == [GOOD]


def test_second_run_downloads_nothing(run):
    run()
    proc, binary = run()
    assert proc.returncode == 0, proc.stderr
    assert _output(binary) == "genuine"
    assert run.downloads == 1


def test_a_tampered_cache_is_never_used_and_is_repaired(run):
    run()
    cached = run.cached[0]
    cached.chmod(0o755)
    cached.write_bytes(BAD)
    proc, binary = run()
    assert proc.returncode == 0, proc.stderr
    assert _output(binary) == "genuine"
    assert run.downloads == 2
    assert "::warning" in proc.stdout
    assert [p.read_bytes() for p in run.cached] == [GOOD]


def test_the_job_gets_its_own_copy_not_the_shared_file(run):
    """Otherwise the file could change between the check and the signing."""
    _, binary = run()
    assert run.cache not in binary.parents
    assert not binary.is_symlink()
    assert binary.stat().st_ino != run.cached[0].stat().st_ino


def test_a_bad_download_fails_and_leaves_nothing_behind(run):
    run.serve(BAD)
    proc, binary = run()
    assert proc.returncode != 0
    assert "::error" in proc.stdout
    assert binary is None, "an unverified binary reached PATH"
    assert run.cached == []


@pytest.mark.parametrize("case", ["unset", "unwritable"])
def test_works_without_a_usable_cache(run, tmp_path, case):
    if case == "unset":
        target = None
    else:
        target = tmp_path / "a-file"
        target.write_text("")
    proc, binary = run(tool_cache=target)
    assert proc.returncode == 0, proc.stderr
    assert _output(binary) == "genuine"


def test_the_retry_helper_is_put_beside_cosign(run):
    _, binary = run()
    helper = binary.parent / "cosign-retry"
    assert os.access(helper, os.X_OK)


def test_an_unpinned_architecture_is_refused(run):
    proc, binary = run(arch="ARM")
    assert proc.returncode != 0
    assert binary is None
    assert run.downloads == 0


def test_action_takes_no_inputs_that_could_move_the_pin():
    doc = yaml.safe_load((ACTION / "action.yml").read_text())
    assert "inputs" not in doc
    assert doc["runs"]["using"] == "composite"
