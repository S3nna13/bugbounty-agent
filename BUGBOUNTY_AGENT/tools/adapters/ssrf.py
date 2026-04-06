"""SSRF testing adapter: SSRFmap."""
from __future__ import annotations

from pathlib import Path

from BUGBOUNTY_AGENT.tools.runner import RunResult, run_tool_with_retry as run_tool, which_or_raise
from BUGBOUNTY_AGENT.tools.validators import validate_url


def run_ssrfmap(
    target_url: str,
    out_dir: Path,
    *,
    timeout_sec: float = 300.0,
) -> RunResult:
    """Run SSRFmap against a URL with suspected SSRF parameter."""
    from urllib.parse import urlparse

    target_url = validate_url(target_url)
    exe = which_or_raise("ssrfmap")

    # Write minimal HTTP GET request file for SSRFmap using the validated target_url
    parsed = urlparse(target_url)
    request_file = out_dir / "request.txt"
    request_file.write_text(
        f"GET {parsed.path or '/'}{'?' + parsed.query if parsed.query else ''} HTTP/1.1\r\n"
        f"Host: {parsed.hostname}\r\n"
        f"\r\n",
        encoding="utf-8",
    )

    argv = [exe, "-r", str(request_file), "-p", "url"]
    return run_tool(
        argv,
        cwd=out_dir,
        timeout_sec=timeout_sec,
        stdout_path=out_dir / "ssrfmap.stdout",
        stderr_path=out_dir / "ssrfmap.err",
        retry_on_timeout=False,
    )
