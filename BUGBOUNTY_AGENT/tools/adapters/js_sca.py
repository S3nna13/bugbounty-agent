"""JavaScript SCA adapter: retire.js."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_retire(target_dir: Path, out_dir: Path, *, timeout_sec: float = 300.0) -> RunResult:
    """Run retire.js to detect vulnerable JavaScript libraries."""
    exe = which_or_raise("retire")
    out = out_dir / "retire.json"
    argv = [exe, "--path", str(target_dir), "--outputformat", "json", "--outputpath", str(out)]
    return run_tool(argv, cwd=out_dir, timeout_sec=timeout_sec, stdout_path=out_dir / "retire.stdout", stderr_path=out_dir / "retire.err")
