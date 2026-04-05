"""403 bypass automation with nomore403."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_nomore403(
    target_url: str,
    work_dir: Path,
    *,
    timeout: int = 120,
) -> RunResult:
    """Attempt 403 bypass techniques against *target_url* using nomore403.

    Equivalent to: ``nomore403 -u <url> -o <output>``
    """
    target_url = validate_url(target_url)
    exe = which_or_raise("nomore403")
    out = work_dir / "nomore403.txt"
    err = work_dir / "nomore403.err"
    argv = [exe, "-u", target_url, "-o", str(out)]
    return run_tool(
        argv,
        cwd=work_dir,
        timeout_sec=float(timeout),
        stdout_path=work_dir / "nomore403.stdout",
        stderr_path=err,
    )
