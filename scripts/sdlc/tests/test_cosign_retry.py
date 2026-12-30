"""cosign-retry repeats a signing call only when the connection dropped.

A refusal (no permission, wrong identity, failed verification) must fail at once:
repeating it hides the reason and can never succeed.

Run: python -m pytest scripts/sdlc/tests -q
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "install-cosign" / "cosign-retry"
# Verbatim from the governance publish this was written for, 2026-12-30.
DROPPED = (
    "Error: signing example.test/app@sha256:00: getting signer: getting key from Fulcio: "
    'retrieving cert: client: Post "https://fulcio.sigstore.dev/api/v1/signingCert": unexpected EOF'
)


@pytest.fixture
def cosign(tmp_path):
    """A stand-in cosign that fails `times` times with `message`, then succeeds."""
    def make(message="", times=0, code=1):
        calls = tmp_path / "calls"
        (tmp_path / "message").write_text(message + "\n")
        fake = tmp_path / "cosign"
        fake.write_text(
            f'#!/bin/bash\necho "$#:$*" >> "{calls}"\n'
            f'if [ $(wc -l < "{calls}") -le {times} ]; then cat "{tmp_path}/message" >&2; exit {code}; fi\n'
            "echo signed\n"
        )
        fake.chmod(0o755)
        sleep = tmp_path / "sleep"
        sleep.write_text(f'#!/bin/bash\necho "$1" >> "{tmp_path}/sleeps"\n')
        sleep.chmod(0o755)

        def run(*args):
            env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "RUNNER_TEMP": str(tmp_path)}
            proc = subprocess.run(["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True)
            return proc, calls.read_text().splitlines()

        return run
    return make


def test_success_runs_once_and_passes_arguments_through(cosign):
    proc, calls = cosign()("sign", "--yes", "a ref")
    assert (proc.returncode, proc.stdout) == (0, "signed\n")
    assert calls == ["3:sign --yes a ref"]


def test_a_dropped_connection_is_retried(cosign):
    proc, calls = cosign(DROPPED, times=1)("sign", "x")
    assert proc.returncode == 0
    assert len(calls) == 2
    assert "::warning" in proc.stderr
    assert "unexpected EOF" in proc.stderr, "the reason must stay in the log"
    assert proc.stdout == "signed\n", "stdout belongs to cosign alone"


@pytest.mark.parametrize("message", [
    "read tcp 10.0.0.1:443: read: connection reset by peer",
    "net/http: TLS handshake timeout",
    "dial tcp: lookup fulcio.sigstore.dev: i/o timeout",
    "dial tcp 1.2.3.4:443: connect: connection refused",
    "write: broken pipe",
    "Post https://rekor.sigstore.dev: context deadline exceeded",
    "unexpected status code 503 Service Unavailable",
])
def test_other_connection_failures_are_retried(cosign, message):
    proc, calls = cosign(message, times=1)("sign", "x")
    assert proc.returncode == 0
    assert len(calls) == 2


def test_gives_up_after_three_tries_with_cosigns_own_exit_code(cosign):
    proc, calls = cosign(DROPPED, times=99, code=7)("sign", "x")
    assert proc.returncode == 7
    assert len(calls) == 3


@pytest.mark.parametrize("message", [
    "Error: no matching signatures: none of the expected identities matched",
    "GET https://example.test/token: DENIED: permission denied, status code 403 Forbidden",
    "error fetching OIDC token: 401 Unauthorized",
    "manifest sha256:5030000000000000000000000000000000000000000000000000000000000504 not found",
])
def test_a_refusal_fails_at_once(cosign, message):
    proc, calls = cosign(message, times=99)("sign", "x")
    assert proc.returncode == 1
    assert len(calls) == 1
