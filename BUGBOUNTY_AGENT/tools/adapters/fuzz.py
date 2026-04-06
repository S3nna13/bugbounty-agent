"""Content discovery adapter: ffuf."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_ffuf(
    target_url: str,
    wordlist: Path,
    out_dir: Path,
    *,
    rate_limit: int | None = None,
    timeout_sec: float = 600.0,
) -> RunResult:
    """Run ffuf content discovery. target_url should contain FUZZ placeholder."""
    validate_url(target_url.replace("FUZZ", "test"))
    exe = which_or_raise("ffuf")
    out = out_dir / "ffuf.json"
    argv = [
        exe, "-u", target_url, "-w", str(wordlist),
        "-o", str(out), "-of", "json",
        "-mc", "200,201,301,302,403", "-ac",
    ]
    if rate_limit and rate_limit > 0:
        argv.extend(["-rate", str(rate_limit)])
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "ffuf.stdout",
        stderr_path=out_dir / "ffuf.err",
    )
