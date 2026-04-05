"""XSS scanning adapter: Dalfox."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_dalfox(
    urls_file: Path,
    out_dir: Path,
    *,
    blind_xss_callback: str | None = None,
    rate_limit: int | None = None,
    timeout_sec: float = 600.0,
) -> RunResult:
    """Run Dalfox XSS scanner on a list of URLs.

    Only invoke when manifest.xss_enabled=True AND scan_mode=active_approved.
    Dalfox is CI/CD-friendly: --format json produces machine-parseable output.
    Pass an interactsh callback URL via blind_xss_callback for blind XSS detection.
    """
    exe = which_or_raise("dalfox")
    out = out_dir / "dalfox.json"
    argv = [exe, "file", str(urls_file), "-o", str(out), "--format", "json", "--no-color"]
    if blind_xss_callback:
        argv.extend(["--blind", blind_xss_callback])
    if rate_limit is not None and rate_limit > 0:
        argv.extend(["--delay", str(max(1, 1000 // rate_limit))])
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "dalfox.stdout",
        stderr_path=out_dir / "dalfox.err",
    )
