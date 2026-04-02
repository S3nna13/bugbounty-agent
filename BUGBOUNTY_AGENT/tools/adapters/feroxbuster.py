"""Feroxbuster directory brute-forcing adapter."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_feroxbuster(
    target_url: str,
    work_dir: Path,
    *,
    rate_limit: int = 10,
    threads: int = 10,
    wordlist: str | None = None,
    timeout: int = 300,
) -> RunResult:
    """Run feroxbuster directory brute-forcing against *target_url*.

    Results are written as JSON lines to ``feroxbuster.json`` inside
    *work_dir*.
    """
    validate_url(target_url)
    exe = which_or_raise("feroxbuster")
    out = work_dir / "feroxbuster.json"
    stderr_path = work_dir / "feroxbuster.err"

    argv = [
        exe,
        "-u", target_url,
        "-o", str(out),
        "--json",
        "-t", str(threads),
        "--rate-limit", str(rate_limit),
    ]
    if wordlist:
        argv.extend(["-w", wordlist])

    return run_tool(
        argv,
        cwd=work_dir,
        timeout_sec=float(timeout),
        stdout_path=work_dir / "feroxbuster.stdout",
        stderr_path=stderr_path,
    )
