"""JWT testing adapter: jwt_tool."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_jwt_tool(
    token: str,
    out_dir: Path,
    *,
    timeout_sec: float = 120.0,
) -> RunResult:
    """Run jwt_tool against a JWT token. Uses -a (all tests) and -np (no proxy)."""
    exe = which_or_raise("jwt_tool")
    argv = [exe, token, "-a", "-np"]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "jwt_tool.stdout",
        stderr_path=out_dir / "jwt_tool.err",
    )
