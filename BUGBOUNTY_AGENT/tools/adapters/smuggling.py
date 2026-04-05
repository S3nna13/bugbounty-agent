"""HTTP request smuggling adapter: Smuggler."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_smuggler(
    target_url: str,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run Smuggler HTTP request smuggling detector."""
    target_url = validate_url(target_url)
    exe = which_or_raise("smuggler")
    argv = [exe, "-u", target_url, "-q"]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "smuggler.stdout",
        stderr_path=out_dir / "smuggler.err",
        retry_on_timeout=False,
    )
