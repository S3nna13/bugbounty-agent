"""Recon adapters: subfinder, httpx (MVP)."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def run_subfinder(domain: str, out_dir: Path, timeout_sec: float = 300.0) -> RunResult:
    exe = which_or_raise("subfinder")
    out = out_dir / "subfinder.txt"
    err = out_dir / "subfinder.err"
    return run_tool(
        [exe, "-d", domain, "-silent", "-o", str(out)],
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "subfinder.stdout",
        stderr_path=err,
    )


def run_httpx(hosts_file: Path, out_dir: Path, timeout_sec: float = 600.0) -> RunResult:
    exe = which_or_raise("httpx")
    out = out_dir / "httpx.txt"
    err = out_dir / "httpx.err"
    return run_tool(
        [exe, "-l", str(hosts_file), "-silent", "-o", str(out), "-tech-detect"],
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "httpx.stdout",
        stderr_path=err,
    )
