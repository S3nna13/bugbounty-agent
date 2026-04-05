"""CRLF injection adapter: CRLFuzz."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_crlfuzz(
    urls_file: Path,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run CRLFuzz against a list of URLs."""
    exe = which_or_raise("crlfuzz")
    out = out_dir / "crlfuzz.txt"
    argv = [exe, "-l", str(urls_file), "-o", str(out), "-s"]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "crlfuzz.stdout",
        stderr_path=out_dir / "crlfuzz.err",
    )
