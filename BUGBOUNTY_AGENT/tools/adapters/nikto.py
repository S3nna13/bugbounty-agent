"""Web server scanning adapter: Nikto."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_nikto(
    target_url: str,
    out_dir: Path,
    *,
    timeout_sec: float = 600.0,
) -> RunResult:
    """Run Nikto web server scanner."""
    target_url = validate_url(target_url)
    exe = which_or_raise("nikto")
    out = out_dir / "nikto.json"
    argv = [
        exe, "-h", target_url, "-Format", "json",
        "-o", str(out), "-nointeractive",
    ]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "nikto.stdout",
        stderr_path=out_dir / "nikto.err",
    )
