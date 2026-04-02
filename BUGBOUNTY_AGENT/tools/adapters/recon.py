"""Recon adapters: subfinder, httpx (MVP)."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_domain


def _validate_domain(domain: str) -> str:
    """Validate and return a sanitized domain string.

    Delegates to shared :func:`~BUGBOUNTY_AGENT.tools.validators.validate_domain`.
    """
    return validate_domain(domain)


def run_subfinder(
    domain: str,
    out_dir: Path,
    *,
    rate_limit: int | None = None,
    timeout_sec: float = 300.0,
) -> RunResult:
    domain = _validate_domain(domain)
    exe = which_or_raise("subfinder")
    out = out_dir / "subfinder.txt"
    err = out_dir / "subfinder.err"
    argv = [exe, "-d", domain, "-silent", "-o", str(out)]
    if rate_limit is not None and rate_limit > 0:
        argv.extend(["-rl", str(rate_limit)])
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "subfinder.stdout",
        stderr_path=err,
    )


def run_httpx(
    hosts_file: Path,
    out_dir: Path,
    *,
    rate_limit: int | None = None,
    timeout_sec: float = 600.0,
) -> RunResult:
    exe = which_or_raise("httpx")
    out = out_dir / "httpx.txt"
    err = out_dir / "httpx.err"
    argv = [exe, "-l", str(hosts_file), "-silent", "-o", str(out), "-tech-detect"]
    if rate_limit is not None and rate_limit > 0:
        argv.extend(["-rl", str(rate_limit)])
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "httpx.stdout",
        stderr_path=err,
    )
