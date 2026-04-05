"""URL enumeration adapters: gau (historical URLs from 4 sources)."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_domain


def run_gau(
    domain: str,
    out_dir: Path,
    *,
    providers: list[str] | None = None,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run gau to enumerate historical URLs (Wayback, AlienVault, CommonCrawl, URLScan).

    gau surfaces forgotten endpoints and old API versions — high-value for finding
    deprecated /v1/ endpoints that may still be live with less hardening.
    """
    domain = validate_domain(domain)
    exe = which_or_raise("gau")
    out = out_dir / "gau.jsonl"
    argv = [exe, domain, "--json", "--o", str(out)]
    if providers:
        argv.extend(["--providers", ",".join(providers)])
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "gau.stdout",
        stderr_path=out_dir / "gau.err",
    )
