"""Uncover asset discovery via Shodan/Censys/Fofa."""

from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool, which_or_raise

_DEFAULT_ENGINES = ["shodan", "censys"]
_ALLOWED_ENGINES = {"shodan", "censys", "fofa", "hunter", "quake", "zoomeye", "netlas", "criminalip"}


def run_uncover(
    query: str,
    work_dir: Path,
    *,
    engines: list[str] | None = None,
    timeout: int = 120,
) -> RunResult:
    """Run uncover asset discovery for the given *query*.

    Results are written as JSON lines to ``uncover.json`` inside
    *work_dir*.

    Parameters
    ----------
    query:
        Search query (e.g. ``"ssl.cert.subject.cn:example.com"``).
    work_dir:
        Working directory for output artifacts.
    engines:
        Search engines to query.  Defaults to ``["shodan", "censys"]``.
    timeout:
        Maximum execution time in seconds.
    """
    if not query or not query.strip():
        raise ValueError("Query must not be empty")

    selected = engines if engines is not None else _DEFAULT_ENGINES
    for eng in selected:
        if eng not in _ALLOWED_ENGINES:
            raise ValueError(f"Unsupported engine: {eng!r}. Allowed: {sorted(_ALLOWED_ENGINES)}")

    exe = which_or_raise("uncover")
    out = work_dir / "uncover.json"
    stderr_path = work_dir / "uncover.err"

    argv = [
        exe,
        "-q", query.strip(),
        "-e", ",".join(selected),
        "-json",
        "-o", str(out),
    ]

    return run_tool(
        argv,
        cwd=work_dir,
        timeout_sec=float(timeout),
        stdout_path=work_dir / "uncover.stdout",
        stderr_path=stderr_path,
    )
