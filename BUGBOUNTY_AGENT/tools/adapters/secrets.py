"""Gitleaks adapter (SARIF report)."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def run_gitleaks(source: Path, out_dir: Path, timeout_sec: float = 600.0) -> RunResult:
    """Run gitleaks detect and write SARIF. Requires gitleaks on PATH."""
    exe = which_or_raise("gitleaks")
    out = out_dir / "gitleaks.sarif"
    out_dir.mkdir(parents=True, exist_ok=True)
    return run_tool(
        [
            exe,
            "detect",
            "--source",
            str(source),
            "--report-format",
            "sarif",
            "--report-path",
            str(out),
            "--no-git",
        ],
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "gitleaks.stdout",
        stderr_path=out_dir / "gitleaks.err",
    )


def run_trufflehog(
    target: Path,
    out_dir: Path,
    *,
    verified_only: bool = True,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run TruffleHog v3 for verified credential detection.

    TruffleHog v3 has 800+ detectors and --only-verified contacts the upstream
    service to confirm the credential is real — dramatically reduces false positives
    vs gitleaks' regex-only approach. Run both; merge and dedup results.
    """
    exe = which_or_raise("trufflehog")
    argv = [exe, "filesystem", str(target), "--json"]
    if verified_only:
        argv.append("--only-verified")
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "trufflehog.stdout",
        stderr_path=out_dir / "trufflehog.err",
    )
