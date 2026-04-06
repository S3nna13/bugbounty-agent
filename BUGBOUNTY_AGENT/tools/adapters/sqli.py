"""SQL injection adapter: sqlmap."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise

_MAX_LEVEL = 3
_MAX_RISK = 3

def run_sqlmap(
    urls_file: Path,
    out_dir: Path,
    *,
    forms: bool = True,
    level: int = 2,
    risk: int = 2,
    timeout_sec: float = 900.0,
) -> RunResult:
    """Run sqlmap SQL injection scanner.

    Only invoke when manifest.sqli_enabled=True AND scan_mode=active_approved.
    level/risk capped at 3 — higher values are impractical for bug bounty
    time budgets and risk damaging target databases.
    """
    exe = which_or_raise("sqlmap")
    lvl = min(level, _MAX_LEVEL)
    rsk = min(risk, _MAX_RISK)
    sqlmap_out = out_dir / "sqlmap_output"
    sqlmap_out.mkdir(parents=True, exist_ok=True)
    argv = [
        exe, "-m", str(urls_file),
        "--batch",
        f"--level={lvl}",
        f"--risk={rsk}",
        "--output-dir", str(sqlmap_out),
        "--random-agent",
    ]
    if forms:
        argv.append("--forms")
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "sqlmap.stdout",
        stderr_path=out_dir / "sqlmap.err",
    )
