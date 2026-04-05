"""Advanced XSS adapter: XSStrike."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_xsstrike(
    target_url: str,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run XSStrike for advanced XSS including DOM-based and WAF bypass."""
    target_url = validate_url(target_url)
    exe = which_or_raise("xsstrike")
    argv = [exe, "-u", target_url, "--skip"]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "xsstrike.stdout",
        stderr_path=out_dir / "xsstrike.err",
        retry_on_timeout=False,
    )
