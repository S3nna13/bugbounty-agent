"""JavaScript analysis adapter: LinkFinder."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_linkfinder(
    target_url: str,
    out_dir: Path,
    *,
    timeout_sec: float = 120.0,
) -> RunResult:
    """Run LinkFinder to extract endpoints from JavaScript files."""
    target_url = validate_url(target_url)
    exe = which_or_raise("linkfinder")
    out = out_dir / "linkfinder.html"
    argv = [exe, "-i", target_url, "-o", str(out)]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "linkfinder.stdout",
        stderr_path=out_dir / "linkfinder.err",
    )
