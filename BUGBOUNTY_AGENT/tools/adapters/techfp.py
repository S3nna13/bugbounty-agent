"""Technology fingerprinting adapter: WhatWeb."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_whatweb(target_url: str, out_dir: Path, *, aggression: int = 1, timeout_sec: float = 300.0) -> RunResult:
    """Run WhatWeb technology fingerprinting. Aggression 1=stealthy, 3=aggressive."""
    target_url = validate_url(target_url)
    exe = which_or_raise("whatweb")
    out = out_dir / "whatweb.json"
    argv = [exe, target_url, "--log-json", str(out), "-a", str(min(aggression, 3))]
    return run_tool(argv, cwd=out_dir, timeout_sec=timeout_sec, stdout_path=out_dir / "whatweb.stdout", stderr_path=out_dir / "whatweb.err")
