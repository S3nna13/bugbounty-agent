"""Subprocess tool runner with timeout and artifact capture."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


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
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    start = time.perf_counter()
    merged_env = {**os.environ, **(env or {})}
    try:
        with open(stdout_path, "wb") as so, open(stderr_path, "wb") as se:
            proc = subprocess.run(
                list(argv),
                cwd=cwd,
                timeout=timeout_sec,
                stdout=so,
                stderr=se,
                env=merged_env,
            )
        exit_code = int(proc.returncode)
    except subprocess.TimeoutExpired:
        exit_code = -1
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
