"""SSTI adapter: tplmap."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_tplmap(
    target_url: str,
    out_dir: Path,
    *,
    level: int = 2,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run tplmap SSTI scanner. Only when ssti_enabled=True AND active_approved."""
    target_url = validate_url(target_url)
    exe = which_or_raise("tplmap")
    argv = [exe, "-u", target_url, "--level", str(min(level, 5))]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "tplmap.stdout",
        stderr_path=out_dir / "tplmap.err",
        retry_on_timeout=False,
    )
