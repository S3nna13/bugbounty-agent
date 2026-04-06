"""VulnHuntr LLM-powered zero-shot vulnerability discovery."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise


def run_vulnhuntr(
    repo_path: Path,
    work_dir: Path,
    *,
    llm: str = "claude",
    timeout: int = 600,
) -> RunResult:
    """Run VulnHuntr against a local repository.

    VulnHuntr uses LLM-powered analysis to discover zero-day
    vulnerabilities in Python codebases.

    Parameters
    ----------
    repo_path:
        Path to the repository to analyse.
    work_dir:
        Working directory for output artifacts.
    llm:
        LLM backend to use (default ``"claude"``).
    timeout:
        Maximum execution time in seconds.
    """
    if not repo_path.is_dir():
        raise ValueError(f"Repository path does not exist or is not a directory: {repo_path}")

    _ALLOWED_LLMS = {"claude", "gpt", "ollama"}
    if llm not in _ALLOWED_LLMS:
        raise ValueError(f"Unsupported LLM backend: {llm!r}. Allowed: {sorted(_ALLOWED_LLMS)}")

    exe = which_or_raise("vulnhuntr")
    stderr_path = work_dir / "vulnhuntr.err"

    argv = [
        exe,
        "-r", str(repo_path),
        "-l", llm,
    ]

    return run_tool(
        argv,
        cwd=work_dir,
        timeout_sec=float(timeout),
        stdout_path=work_dir / "vulnhuntr.stdout",
        stderr_path=stderr_path,
    )
