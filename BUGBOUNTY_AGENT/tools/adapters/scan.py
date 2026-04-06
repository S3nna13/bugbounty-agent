"""Nuclei, Semgrep, Trivy adapters."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def run_nuclei(
    urls_file: Path,
    out_dir: Path,
    *,
    rate_limit: int = 150,
    tags: list[str] | None = None,
    severities: list[str] | None = None,
    exclude_tags: list[str] | None = None,
    timeout_sec: float = 1800.0,
) -> RunResult:
    exe = which_or_raise("nuclei")
    out = out_dir / "nuclei.jsonl"
    args = [
        exe,
        "-l",
        str(urls_file),
        "-o",
        str(out),
        "-jsonl",
        "-rl",
        str(rate_limit),
        "-silent",
    ]
    if tags:
        args.extend(["-tags", ",".join(tags)])
    if exclude_tags:
        args.extend(["-etags", ",".join(exclude_tags)])
    if severities:
        args.extend(["-severity", ",".join(severities)])
    return run_tool(
        args,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "nuclei.stdout",
        stderr_path=out_dir / "nuclei.err",
    )


def run_semgrep(path: Path, out_dir: Path, timeout_sec: float = 900.0) -> RunResult:
    exe = which_or_raise("semgrep")
    sarif = out_dir / "semgrep.sarif"
    return run_tool(
        [exe, "--config", "auto", "--sarif", "--output", str(sarif), str(path)],
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "semgrep.stdout",
        stderr_path=out_dir / "semgrep.err",
    )


def run_trivy_fs(path: Path, out_dir: Path, timeout_sec: float = 900.0) -> RunResult:
    exe = which_or_raise("trivy")
    rep = out_dir / "trivy.sarif"
    return run_tool(
        [exe, "fs", "--format", "sarif", "--output", str(rep), str(path)],
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "trivy.stdout",
        stderr_path=out_dir / "trivy.err",
    )
