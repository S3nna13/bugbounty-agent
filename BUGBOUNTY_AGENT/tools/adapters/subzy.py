"""Subdomain takeover detection with subzy."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def run_subzy(
    hosts_file: Path,
    work_dir: Path,
    *,
    timeout: int = 120,
) -> RunResult:
    """Check subdomains in *hosts_file* for potential takeover using subzy.

    Equivalent to: ``subzy run --targets <hosts_file> --output <output>``
    """
    exe = which_or_raise("subzy")
    out = work_dir / "subzy.json"
    err = work_dir / "subzy.err"
    argv = [exe, "run", "--targets", str(hosts_file), "--output", str(out)]
    return run_tool(
        argv,
        cwd=work_dir,
        timeout_sec=float(timeout),
        stdout_path=work_dir / "subzy.stdout",
        stderr_path=err,
    )
