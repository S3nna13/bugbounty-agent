"""Cloud resource enumeration adapter: S3Scanner."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise


def run_s3scanner(bucket_file: Path, out_dir: Path, *, timeout_sec: float = 300.0) -> RunResult:
    """Run S3Scanner to check for misconfigured S3 buckets."""
    exe = which_or_raise("s3scanner")
    argv = [exe, "--bucket-file", str(bucket_file), "--json"]
    return run_tool(argv, cwd=out_dir, timeout_sec=timeout_sec, stdout_path=out_dir / "s3scanner.stdout", stderr_path=out_dir / "s3scanner.err")
