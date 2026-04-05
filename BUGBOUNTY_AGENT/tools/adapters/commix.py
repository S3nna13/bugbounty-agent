"""Command injection adapter: Commix."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_commix(
    target_url: str,
    out_dir: Path,
    *,
    level: int = 2,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run Commix command injection scanner. Only when cmdi_enabled=True AND active_approved."""
    target_url = validate_url(target_url)
    exe = which_or_raise("commix")
    argv = [
        exe, "--url", target_url, "--batch",
        "--output-dir", str(out_dir),
        "--level", str(min(level, 3)),
    ]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "commix.stdout",
        stderr_path=out_dir / "commix.err",
        retry_on_timeout=False,
    )
