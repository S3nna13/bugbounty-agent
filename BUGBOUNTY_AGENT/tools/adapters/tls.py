"""TLS/SSL testing adapter: testssl.sh."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_testssl(
    target_host: str,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run testssl.sh for TLS/SSL configuration analysis."""
    exe = which_or_raise("testssl.sh")
    out = out_dir / "testssl.json"
    argv = [exe, "--jsonfile", str(out), "--quiet", target_host]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "testssl.stdout",
        stderr_path=out_dir / "testssl.err",
    )
