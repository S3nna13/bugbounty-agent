"""Subprocess tool runner with timeout and artifact capture."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from tenacity import RetryError, retry, retry_if_result, stop_after_attempt, wait_exponential

from BUGBOUNTY_AGENT.sandbox.executor import ALLOWED_ENV_KEYS

logger = logging.getLogger(__name__)

TOOL_BINARY_ALLOWLIST = {
    "subfinder", "httpx", "nuclei", "dnsx", "naabu",
    "arjun", "gowitness", "trufflehog", "sqlmap", "dalfox",
    "gau", "graphql-cop", "pyshark", "semgrep", "katana",
    "trivy", "alterx", "wafw00f", "nomore403", "osv-scanner",
    "subzy", "notify", "interactsh-client", "feroxbuster",
    "schemathesis", "vulnhuntr", "uncover",
}


@dataclass
class RunResult:
    exit_code: int | None
    stdout_path: str
    stderr_path: str
    duration_ms: int
    argv: list[str]
    error: str = ""


def which_or_raise(binary: str) -> str:
    p = shutil.which(binary)
    if not p:
        raise FileNotFoundError(f"Required tool not found on PATH: {binary}")
    return p


def run_tool(
    argv: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout_sec: float = 600.0,
    stdout_path: Path,
    stderr_path: Path,
    env: dict[str, str] | None = None,
) -> RunResult:
    # Binary allowlist check
    binary_name = Path(argv[0]).name
    if binary_name not in TOOL_BINARY_ALLOWLIST:
        raise ValueError(
            f"Binary {binary_name!r} is not in the tool allowlist. "
            f"Allowed: {sorted(TOOL_BINARY_ALLOWLIST)}"
        )

    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    start = time.perf_counter()
    minimal = {k: os.environ[k] for k in ALLOWED_ENV_KEYS if k in os.environ}
    merged_env = {**minimal, **(env or {})}
    try:
        with open(stdout_path, "wb") as so, open(stderr_path, "wb") as se:
            proc = subprocess.Popen(
                list(argv),
                cwd=cwd,
                stdout=so,
                stderr=se,
                env=merged_env,
            )
            try:
                proc.wait(timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                exit_code = -1
            else:
                exit_code = int(proc.returncode)
    except Exception as exc:
        logger.error("run_tool failed for %s: %s", list(argv), exc, exc_info=True)
        exit_code = -2
        error_msg = str(exc)
    else:
        error_msg = ""
    duration_ms = int((time.perf_counter() - start) * 1000)
    return RunResult(
        exit_code=exit_code,
        stdout_path=str(stdout_path),
        stderr_path=str(stderr_path),
        duration_ms=duration_ms,
        argv=list(argv),
        error=error_msg,
    )


# ---------------------------------------------------------------------------
# A1: Retry wrapper with tenacity
# ---------------------------------------------------------------------------

_TRANSIENT_EXIT_CODES = {-1, -2}  # timeout, launch failure


def _is_transient_failure(result: RunResult) -> bool:
    """Return True if the result represents a transient failure worth retrying."""
    return result.exit_code in _TRANSIENT_EXIT_CODES


def run_tool_with_retry(
    argv: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout_sec: float = 600.0,
    stdout_path: Path,
    stderr_path: Path,
    env: dict[str, str] | None = None,
    max_attempts: int = 3,
) -> RunResult:
    """Wrapper around :func:`run_tool` that retries on transient failures.

    Retries when exit_code is -1 (timeout) or -2 (launch failure) using
    exponential backoff.  Returns the last :class:`RunResult` on exhaustion.
    """

    @retry(
        retry=retry_if_result(_is_transient_failure),
        stop=stop_after_attempt(max_attempts),
        wait=wait_exponential(multiplier=1, min=1, max=30),
        reraise=False,
    )
    def _inner() -> RunResult:
        return run_tool(
            argv,
            cwd=cwd,
            timeout_sec=timeout_sec,
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            env=env,
        )

    try:
        return _inner()
    except RetryError as retry_err:
        # All attempts exhausted — return the last RunResult.
        return retry_err.last_attempt.result()
