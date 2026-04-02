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

from BUGBOUNTY_AGENT.sandbox.executor import ALLOWED_ENV_KEYS

logger = logging.getLogger(__name__)

TOOL_BINARY_ALLOWLIST = {
    "subfinder", "httpx", "nuclei", "nmap", "dnsx", "naabu",
    "arjun", "gowitness", "trufflehog", "sqlmap", "dalfox",
    "gau", "graphql-cop", "pyshark", "semgrep", "nikto",
    "ffuf", "feroxbuster", "wfuzz", "amass", "theHarvester",
}


@dataclass
class RunResult:
    exit_code: int | None
    stdout_path: str
    stderr_path: str
    duration_ms: int
    argv: list[str]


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
    except Exception:
        exit_code = -2
    duration_ms = int((time.perf_counter() - start) * 1000)
    return RunResult(
        exit_code=exit_code,
        stdout_path=str(stdout_path),
        stderr_path=str(stderr_path),
        duration_ms=duration_ms,
        argv=list(argv),
    )
