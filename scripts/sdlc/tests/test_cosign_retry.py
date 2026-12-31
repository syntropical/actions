"""cosign-retry repeats a signing call only when the connection dropped.

A refusal (no permission, wrong identity, failed verification) must fail at once:
repeating it hides the reason and can never succeed.

Run: python -m pytest scripts/sdlc/tests -q
"""
from __future__ import annotations

import os
import subprocess
import time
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


# Verbatim from the governance snapshot delivery that hung for ten minutes, 2026-12-31.
TOKEN_DROPPED = (
    'error fetching GitHub OIDC token (will retry): Get "https://run-actions.example.test/idtoken": unexpected EOF'
)
PROMPT = "Non-interactive mode detected, using device flow."


@pytest.fixture
def prompting(tmp_path):
    """A stand-in cosign whose first `times` runs print `lines`, then wait for a person."""
    def make(lines, times):
        calls = tmp_path / "calls"
        (tmp_path / "lines").write_text("\n".join(lines) + "\n")
        fake = tmp_path / "cosign"
        fake.write_text(
            f'#!/bin/bash\necho x >> "{calls}"\n'
            f'if [ $(wc -l < "{calls}") -le {times} ]; then cat "{tmp_path}/lines" >&2; exec /bin/sleep 30; fi\n'
            "echo signed\n"
        )
        fake.chmod(0o755)
        sleep = tmp_path / "sleep"
        sleep.write_text("#!/bin/bash\nexec /bin/sleep 0.05\n")
        sleep.chmod(0o755)
        env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "RUNNER_TEMP": str(tmp_path)}
        start = time.monotonic()
        proc = subprocess.run(["bash", str(SCRIPT), "sign", "x"], env=env, capture_output=True, text=True)
        return proc, len(calls.read_text().splitlines()), time.monotonic() - start
    return make


def test_a_dropped_token_request_is_retried_without_waiting_for_a_person(prompting):
    proc, calls, took = prompting([TOKEN_DROPPED, PROMPT], times=1)
    assert (proc.returncode, proc.stdout, calls) == (0, "signed\n", 2)
    assert took < 15, "cosign must be stopped when it asks a person to sign in"
    assert "unexpected EOF" in proc.stderr


def test_a_sign_in_prompt_without_a_dropped_connection_fails_at_once(prompting):
    """For example a job without `id-token: write`: repeating it can never succeed."""
    proc, calls, took = prompting([PROMPT], times=99)
    assert (proc.returncode, calls) == (1, 1)
    assert took < 15
