"""Web screenshot adapter: GoWitness."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def run_gowitness(
    urls_file: Path,
    out_dir: Path,
    *,
    threads: int = 4,
    timeout_sec: float = 600.0,
) -> RunResult:
    """Run GoWitness to screenshot all discovered URLs.

    Screenshots provide visual recon context — quickly identify login pages,
    admin panels, and default installations that are high-value targets.
    Saved to out_dir/screenshots/ as evidence blobs.
    """
    exe = which_or_raise("gowitness")
    screenshots_dir = out_dir / "screenshots"
    screenshots_dir.mkdir(parents=True, exist_ok=True)
    argv = [
        exe, "scan", "file",
        "-f", str(urls_file),
        "--screenshot-path", str(screenshots_dir),
        "--threads", str(threads),
    ]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "gowitness.stdout",
        stderr_path=out_dir / "gowitness.err",
    )
