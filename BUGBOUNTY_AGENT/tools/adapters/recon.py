"""Recon adapters: subfinder, httpx (MVP)."""

from __future__ import annotations

import re
from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise

_DOMAIN_RE = re.compile(
    r"[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*"
)


def _validate_domain(domain: str) -> str:
    """Validate and return a sanitized domain string."""
    if not domain or not _DOMAIN_RE.fullmatch(domain):
        raise ValueError(
            f"Invalid domain: {domain!r}. Must be a valid hostname."
        )
    return domain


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
