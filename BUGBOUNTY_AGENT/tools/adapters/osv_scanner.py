"""Google OSV-Scanner for dependency vulnerabilities."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def run_osv_scanner(
    target_path: Path,
    work_dir: Path,
    *,
    lockfile: str | None = None,
    timeout: int = 120,
) -> RunResult:
    """Scan *target_path* for known dependency vulnerabilities using osv-scanner.

    When *lockfile* is provided: ``osv-scanner --json --lockfile <lockfile> -o <output>``
    Otherwise: ``osv-scanner --json -r <dir> -o <output>``
    """
    exe = which_or_raise("osv-scanner")
    out = work_dir / "osv-scanner.json"
    err = work_dir / "osv-scanner.err"
    if lockfile is not None:
        argv = [exe, "--json", "--lockfile", lockfile, "-o", str(out)]
    else:
        argv = [exe, "--json", "-r", str(target_path), "-o", str(out)]
    return run_tool(
        argv,
        cwd=work_dir,
        timeout_sec=float(timeout),
        stdout_path=work_dir / "osv-scanner.stdout",
        stderr_path=err,
    )
