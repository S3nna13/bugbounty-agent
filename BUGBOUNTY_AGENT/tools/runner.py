"""Subprocess tool runner with timeout and artifact capture."""

from __future__ import annotations

import logging
import os
import signal
import shutil
import subprocess
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from tenacity import RetryError, retry, retry_if_result, stop_after_attempt, wait_exponential

from BUGBOUNTY_AGENT.sandbox.executor import ALLOWED_ENV_KEYS

logger = logging.getLogger(__name__)

_ACTIVE_PROCS: dict[int, subprocess.Popen[bytes]] = {}
_ACTIVE_PROCS_LOCK = threading.Lock()

TOOL_BINARY_ALLOWLIST = {
    "subfinder", "httpx", "nuclei", "dnsx", "naabu",
    "arjun", "gowitness", "trufflehog", "sqlmap", "dalfox",
    "gau", "graphql-cop", "pyshark", "semgrep", "katana",
    "trivy", "alterx", "wafw00f", "nomore403", "osv-scanner",
    "subzy", "notify", "interactsh-client", "feroxbuster",
    "schemathesis", "vulnhuntr", "uncover",
    "commix", "tplmap", "crlfuzz",
    "corsy", "jwt_tool", "smuggler",
    "ssrfmap", "ffuf", "nikto",
    "retire", "whatweb", "s3scanner",
    "linkfinder", "testssl.sh", "xsstrike",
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


def _register_proc(proc: subprocess.Popen[bytes]) -> None:
    with _ACTIVE_PROCS_LOCK:
        _ACTIVE_PROCS[id(proc)] = proc


def _unregister_proc(proc: subprocess.Popen[bytes]) -> None:
    with _ACTIVE_PROCS_LOCK:
        _ACTIVE_PROCS.pop(id(proc), None)


def _terminate_proc(proc: subprocess.Popen[bytes]) -> None:
    try:
        if os.name != "nt":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                proc.kill()
        else:
            proc.kill()
    except ProcessLookupError:
        return
    except Exception:
        logger.warning("failed to terminate tool process pid=%s", proc.pid, exc_info=True)


def terminate_active_tools() -> int:
    """Kill all currently running tool subprocesses.

    Returns the number of processes that were targeted for termination.
    """
    with _ACTIVE_PROCS_LOCK:
        procs = list(_ACTIVE_PROCS.values())
    for proc in procs:
        _terminate_proc(proc)
    return len(procs)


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
                start_new_session=(os.name != "nt"),
            )
            _register_proc(proc)
            try:
                proc.wait(timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                _terminate_proc(proc)
                proc.wait()
                exit_code = -1
            else:
                exit_code = int(proc.returncode)
            finally:
                _unregister_proc(proc)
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
    retry_on_timeout: bool = True,
) -> RunResult:
    """Wrapper around :func:`run_tool` that retries on transient failures.

    When retry_on_timeout=False, timeout (exit_code=-1) is NOT retried.
    This should be set for active/destructive tools (sqlmap, dalfox, commix).
    Launch failures (exit_code=-2) are always retried.
    """
    transient_codes = set(_TRANSIENT_EXIT_CODES)
    if not retry_on_timeout:
        transient_codes.discard(-1)

    def _is_retry_worthy(result: RunResult) -> bool:
        return result.exit_code in transient_codes

    @retry(
        retry=retry_if_result(_is_retry_worthy),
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
        try:
            return retry_err.last_attempt.result()
        except Exception as exc:
            return RunResult(
                exit_code=-2,
                stdout_path=str(stdout_path),
                stderr_path=str(stderr_path),
                duration_ms=0,
                argv=list(argv),
                error=f"all_retries_failed:{exc}",
            )
