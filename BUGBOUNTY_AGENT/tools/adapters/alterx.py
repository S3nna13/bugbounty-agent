"""Alterx smart subdomain permutation generation."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_domain


def run_alterx(
    domain: str,
    work_dir: Path,
    *,
    timeout: int = 60,
) -> RunResult:
    """Generate subdomain permutations for *domain* using alterx.

    Equivalent to: ``echo <domain> | alterx -o <output>``
    """
    domain = validate_domain(domain)
    exe = which_or_raise("alterx")
    out = work_dir / "alterx.txt"
    err = work_dir / "alterx.err"
    argv = [exe, "-d", domain, "-silent", "-o", str(out)]
    return run_tool(
        argv,
        cwd=work_dir,
        timeout_sec=float(timeout),
        stdout_path=work_dir / "alterx.stdout",
        stderr_path=err,
    )
