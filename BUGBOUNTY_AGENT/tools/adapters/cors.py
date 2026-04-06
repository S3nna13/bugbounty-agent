"""CORS misconfiguration adapter: Corsy."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_corsy(
    urls_file: Path,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run Corsy CORS misconfiguration scanner."""
    exe = which_or_raise("corsy")
    out = out_dir / "corsy.json"
    argv = [exe, "-i", str(urls_file), "-o", str(out)]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "corsy.stdout",
        stderr_path=out_dir / "corsy.err",
    )
