"""Parameter discovery adapter: Arjun."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def run_arjun(
    urls_file: Path,
    out_dir: Path,
    *,
    rate_limit: int | None = None,
    timeout_sec: float = 600.0,
) -> RunResult:
    """Run Arjun to discover hidden GET/POST parameters.

    Arjun's wordlist-based parameter fuzzing finds parameters that nuclei
    template scanning misses, which often leads to injection and IDOR findings.
    Only run after URLs are confirmed in-scope via ScopeManifest.
    """
    exe = which_or_raise("arjun")
    out = out_dir / "arjun.json"
    argv = [exe, "-i", str(urls_file), "-oJ", str(out), "--stable"]
    if rate_limit is not None and rate_limit > 0:
        argv.extend(["-t", str(min(rate_limit, 5))])
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "arjun.stdout",
        stderr_path=out_dir / "arjun.err",
    )
